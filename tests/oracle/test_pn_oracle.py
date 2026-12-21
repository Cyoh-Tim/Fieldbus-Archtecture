"""PROFINET IO Device — 오라클: scapy (contrib.pnio, pnio_dcp, pnio_rpc, dcerpc, lldp, snmp, msrpce ept).

scapy 의 PROFINET 모듈은 Wireshark 디섹터와 같은 사양 필드 정의를 따르는 독립 구현체다.
요청은 scapy 로 만들고, 스택의 응답도 scapy 로 해석해서 사양 형태로 읽히는지 본다.
DUT 는 pn_oracle_pipe (mock Ethernet, 스테이션 이름 "oracle-dut", vendor 0xABCD, device 0x0001).
어댑터 수준 항목(T12-9, T2)은 pn_oracle_app (fb_api + adapters/profinet, BUILD_DAEMON=ON 빌드에만 있음).
"""
import json
import struct
import subprocess
import uuid
import xml.etree.ElementTree as ET

import pytest
from scapy.all import Dot1Q, Ether, raw
from scapy.config import conf
from scapy.contrib.lldp import (LLDPDU, LLDPDUChassisID, LLDPDUEndOfLLDPDU, LLDPDUGenericOrganisationSpecific,
                                LLDPDUManagementAddress, LLDPDUPortID, LLDPDUTimeToLive)
from scapy.contrib.pnio import ProfinetIO
from scapy.contrib.pnio_dcp import (DCPDeviceOptionsBlock, DCPDeviceRoleBlock, DCPIPBlock, DCPNameOfStationBlock,
                                    ProfinetDCP)
from scapy.contrib.pnio_rpc import (
    AlarmCRBlockReq,
    AlarmCRBlockRes,
    Alarm_Low,
    ARBlockReq,
    ARBlockRes,
    ExpectedSubmodule,
    ExpectedSubmoduleAPI,
    ExpectedSubmoduleBlockReq,
    ExpectedSubmoduleDataDescription,
    IOCRAPI,
    IOCRAPIObject,
    IM0Block,
    IM1Block,
    IOCRBlockReq,
    IODControlReq,
    IODControlRes,
    IODReadReq,
    IODReadRes,
    IODWriteReq,
    IODWriteRes,
    PNIOServiceReqPDU,
    PNIOServiceResPDU,
)
from scapy.layers.dcerpc import DceRpc4, NDRContextHandle
from scapy.layers.msrpce.ept import protocol_tower_t
from scapy.layers.msrpce.raw.ept import ept_lookup_Request, ept_lookup_Response
from scapy.layers.snmp import SNMP, SNMPbulk, SNMPget, SNMPnext, SNMPresponse, SNMPset, SNMPvarbind

from conftest import REPO, PnPipe, dut_path, known_defect

CONTROLLER_MAC = "00:11:22:33:44:55"
DCP_MCAST = "01:0e:cf:00:00:00"
PNIO_DEVICE_IF = "dea00001-6c97-11d1-8271-00a02442df7d"
AR_UUID = "a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf"


def tx_frames(lines):
    return [Ether(b) for tag, b in lines if tag == "TX"]


def identify_all(pn):
    req = (Ether(dst=DCP_MCAST, src=CONTROLLER_MAC, type=0x8892)
           / ProfinetIO(frameID=0xFEFE)
           / ProfinetDCP(service_id=0x05, service_type=0x00, xid=0x1234,
                         reserved=1, option=0xFF, sub_option=0xFF))
    out = pn.eth(raw(req))
    out += pn.cmd("POLL 1100")  # response delay 반영
    for f in tx_frames(out):
        if f.haslayer(ProfinetIO) and f[ProfinetIO].frameID == 0xFEFF:
            return f
    return None


# 입력 IOCR (Device → Controller) 의 C_SDU 배치. 사양대로 IOCRBlockReq 의 FrameOffset 이 정한다.
#   (0,1) DAP, (0,0x8000) 인터페이스, (0,0x8001) 포트: 데이터 0바이트 → IOPS 1바이트씩 @0,@1,@2
#   (1,1) IO 서브모듈 입력 32바이트 @3..@34, IOPS @35
#   출력 부분에 대한 IOCS (1,1) @36
IN_LAYOUT_DATA = [(0, 1, 0), (0, 0x8000, 1), (0, 0x8001, 2), (1, 1, 3)]
IN_LAYOUT_IOCS = [(1, 1, 36)]
# 출력 IOCR (Controller → Device): (1,1) 출력 32바이트 @0..@31, IOPS @32,
#   입력 쪽 서브모듈 4개의 IOCS @33..@36
OUT_LAYOUT_DATA = [(1, 1, 0)]
OUT_LAYOUT_IOCS = [(0, 1, 33), (0, 0x8000, 34), (0, 0x8001, 35), (1, 1, 36)]
IO_DATA_LEN = 32
C_SDU_LEN = 40  # IOCRBlockReq DataLength (RT_CLASS_1 최소 40)
CM_INITIATOR_OBJECT_UUID = "dea00000-6c97-11d1-8271-00640001abcd"
SESSION_KEY = 1


def _iocr_objects(entries):
    return [IOCRAPIObject(SlotNumber=sl, SubslotNumber=ss, FrameOffset=off) for sl, ss, off in entries]


DEFAULT_LAYOUT = (IN_LAYOUT_DATA, IN_LAYOUT_IOCS, OUT_LAYOUT_DATA, OUT_LAYOUT_IOCS)


def connect_pdu(station=b"controller", scf=32, rr=16, slot1_module=0x00000010,
                alarm_ref=1, layout=DEFAULT_LAYOUT, startup_mode=0,
                iocr_prio=6, alarm_tag_low=0xA000, alarm_tag_high=0xC000, rta_tf=1, rta_retries=3, hold=3):
    """사양 형태의 Connect.req (ARBlockReq + 입력/출력 IOCR + AlarmCR + ExpectedSubmodule).

    기본 주기는 SCF=32 × RR=16 × 31.25µs = 16ms (GSDML 이 허용해야 하는 값, 장치 최소 8ms 이상).
    alarm_ref 는 컨트롤러의 LocalAlarmReference (장치 알람의 AlarmDstEndpoint 가 된다).
    layout 은 (입력 IODataObjects, 입력 IOCS, 출력 IODataObjects, 출력 IOCS) 의 (slot, subslot, FrameOffset) 목록.
    startup_mode 는 ARProperties.StartupMode (bit 30): 0 Legacy, 1 Advanced.
    iocr_prio / alarm_tag_low / alarm_tag_high 는 IOCRTagHeader 우선순위와 AlarmCRTagHeaderLow/High (사양 고정값 6 / 0xA000 / 0xC000, 거부 시험용).
    hold 는 IOCR 의 WatchdogFactor·DataHoldFactor (기본 3). 랩 하네스가 부하 여유를 둘 때만 키운다.
    """
    in_data, in_iocs, out_data, out_iocs = layout
    common = dict(LT=0x8892, IOCRProperties_RTClass=2, DataLength=C_SDU_LEN,
                  SendClockFactor=scf, ReductionRatio=rr, Phase=1, WatchdogFactor=hold,
                  DataHoldFactor=hold, IOCRTagHeader_IOUserPriority=iocr_prio,
                  IOCRMulticastMACAdd="01:0e:cf:00:00:00")
    in_iocr = IOCRBlockReq(
        IOCRType=1, IOCRReference=1, FrameID=0x8001, **common,
        APIs=[IOCRAPI(API=0, IODataObjects=_iocr_objects(in_data),
                      IOCSs=_iocr_objects(in_iocs))])
    out_iocr = IOCRBlockReq(
        IOCRType=2, IOCRReference=2, FrameID=0x8000, **common,
        APIs=[IOCRAPI(API=0, IODataObjects=_iocr_objects(out_data),
                      IOCSs=_iocr_objects(out_iocs))])
    ar = ARBlockReq(ARType=1, ARUUID=AR_UUID, SessionKey=SESSION_KEY,
                    CMInitiatorMacAdd=CONTROLLER_MAC,
                    CMInitiatorObjectUUID=CM_INITIATOR_OBJECT_UUID,
                    ARProperties_State=1, ARProperties_ParametrizationServer=0,
                    ARProperties_StartupMode=startup_mode,
                    CMInitiatorActivityTimeoutFactor=600, CMInitiatorUDPRTPort=0x8892,
                    CMInitiatorStationName=station)
    alarm = AlarmCRBlockReq(AlarmCRType=1, LT=0x8892, RTATimeoutFactor=rta_tf, RTARetries=rta_retries,
                            LocalAlarmReference=alarm_ref, MaxAlarmDataLength=200,
                            AlarmCRTagHeaderHigh=alarm_tag_high, AlarmCRTagHeaderLow=alarm_tag_low)
    # NO_IO(Type 0) 서브모듈에도 Input DataDescription 1개(길이 0, IOCS 1, IOPS 1)가 따라온다:
    # Wireshark dissect_ExpectedSubmoduleBlockReq case 0x00 "one Input DataDescription Block follows",
    # p-net pf_get_exp_submodule "At least one submodule data descriptor", scapy count_from (2 if Type==3 else 1).
    # scapy 는 빌드할 때 count_from 을 쓰지 않으므로 직접 넣어야 한다 (없으면 scapy 자신도 되읽지 못한다).
    no_io = [ExpectedSubmoduleDataDescription(DataDescription=1, SubmoduleDataLength=0, LengthIOCS=1, LengthIOPS=1)]
    exp = ExpectedSubmoduleBlockReq(APIs=[
        ExpectedSubmoduleAPI(API=0, SlotNumber=0, ModuleIdentNumber=0x00000001, Submodules=[
            ExpectedSubmodule(SubslotNumber=1, SubmoduleIdentNumber=0x00000001,
                              SubmoduleProperties_Type=0, DataDescription=list(no_io)),
            ExpectedSubmodule(SubslotNumber=0x8000, SubmoduleIdentNumber=0x00000002,
                              SubmoduleProperties_Type=0, DataDescription=list(no_io)),
            ExpectedSubmodule(SubslotNumber=0x8001, SubmoduleIdentNumber=0x00000003,
                              SubmoduleProperties_Type=0, DataDescription=list(no_io))]),
        ExpectedSubmoduleAPI(API=0, SlotNumber=1, ModuleIdentNumber=slot1_module, Submodules=[
            ExpectedSubmodule(SubslotNumber=1, SubmoduleIdentNumber=0x00000011,
                              SubmoduleProperties_Type=3,
                              DataDescription=[
                                  ExpectedSubmoduleDataDescription(DataDescription=1, SubmoduleDataLength=IO_DATA_LEN, LengthIOCS=1, LengthIOPS=1),
                                  ExpectedSubmoduleDataDescription(DataDescription=2, SubmoduleDataLength=IO_DATA_LEN, LengthIOCS=1, LengthIOPS=1)])]),
    ])
    return pnio_request(0, [ar, in_iocr, out_iocr, alarm, exp], seqnum=1)


def pnio_request(opnum, blocks, seqnum):
    """PNIO Device 인터페이스로 가는 DCE/RPC 요청 (opnum 0 Connect, 2 Read, 3 Write, 4 Control)."""
    # 장치 object UUID 노드 = Instance(2) DeviceID(2) VendorID(2) — DUT 는 instance 1, device 0x0001, vendor 0xABCD.
    # p-net src/device/pf_cmrpc_epm.c (EPM 응답 object 노드: 0x0001, device_id, vendor_id), p-net test/test_cmrpc.cpp 의
    # 캡처 (…0001 BEEF FEED, device 0xBEEF / vendor 0xFEED), docs/protocols/profinet.md:194·:1011.
    # (2026-10-27 정정: Vendor·Device 순서를 바꿔 0001abcd0001 로 적었었다 — #151 반론, fable 2차 의견 동의.)
    rpc = DceRpc4(ptype="request", flags1=0x20, opnum=opnum, if_id=PNIO_DEVICE_IF,
                  object="dea00000-6c97-11d1-8271-00010001abcd",
                  act_id=str(uuid.UUID(int=1)), seqnum=seqnum)
    return rpc / PNIOServiceReqPDU(args_max=16384, blocks=blocks)


def ndr_response(rsp):
    """응답 NDR: PNIOStatus(4) ArgsLength(4) MaxCount(4) Offset(4) ActualCount(4) Blocks.

    정수 필드는 DCE/RPC 헤더의 drep 바이트 순서를 따른다 (PNIOStatus 도 32비트 정수로 읽는다.
    Wireshark dissect_PNIO_status 와 scapy PNIOServiceResPDU 가 같은 규칙).
    반환: (PNIOStatus 정수, blocks 바이트).
    """
    stub = raw(rsp.payload)
    fmt = "<" if rsp.endian == 1 else ">"
    status, args_len = struct.unpack(fmt + "II", stub[:8])
    return status, stub[20:20 + args_len]


def split_blocks(data):
    """BlockHeader(BlockType(2) BlockLength(2) Version(2)) 로 블록을 나눈다. 블록 필드는 항상 빅 엔디안."""
    out = []
    off = 0
    while off + 4 <= len(data):
        btype, blen = struct.unpack(">HH", data[off:off + 4])
        out.append((btype, data[off:off + 4 + blen]))
        off += 4 + blen
    return out


def rpc_response(lines):
    for tag, b in lines:
        if tag == "RSP":
            return DceRpc4(b)
    return None


# ---------------------------------------------------------------- DCP
def test_dcp_identify_is_answered(pn_dut):
    f = identify_all(pn_dut)
    assert f is not None, "Identify.Res 없음"
    dcp = f[ProfinetDCP]
    assert dcp.service_id == 0x05 and dcp.service_type == 0x01
    assert dcp.xid == 0x1234


def test_dcp_identify_name_of_station(pn_dut):
    f = identify_all(pn_dut)
    names = [bytes(b.name_of_station) for b in f[ProfinetDCP].dcp_blocks
             if isinstance(b, DCPNameOfStationBlock)]
    assert names == [b"oracle-dut"]


def test_dcp_identify_device_role(pn_dut):
    # T12-2 가 먼저 고쳐져야 블록 해석이 맞는다.
    f = identify_all(pn_dut)
    roles = [b.device_role_details for b in f[ProfinetDCP].dcp_blocks
             if isinstance(b, DCPDeviceRoleBlock)]
    assert roles == [0x01]


# ---------------------------------------------------------------- LLDP
def test_lldp_pno_oui(pn_dut):
    frames = [f for f in tx_frames(pn_dut.startup) if f.type == 0x88CC]
    assert frames, "시작 시 LLDP 송신 없음"
    ouis = {t.org_code for t in frames[0].getlayer(LLDPDU).iterpayloads()
            if isinstance(t, LLDPDUGenericOrganisationSpecific)}
    assert 0x000ECF in ouis


# LLDPDU 내용 (T12-11). 독립 구현 p-net src/common/pf_lldp.c: Port ID subtype 7 (locally assigned) 값은 "port-001"
# (legacy) 또는 "port-001.<NameOfStation>" (PROFINET 2.4 standard), 송신 TLV 는 Chassis ID·Port ID·TTL 다음
# PNO Port Status (OUI 00-0E-CF subtype 2), PNO Chassis MAC (subtype 5), IEEE 802.3 MAC/PHY (OUI 00-12-0F subtype 1),
# Management Address (IPv4) 순서 (pf_lldp.c `pf_lldp_build`). 판정은 scapy contrib.lldp 디섹트.
def _lldp_tlvs(pn_dut):
    frames = [f for f in tx_frames(pn_dut.startup) if f.type == 0x88CC]
    assert frames, "시작 시 LLDP 송신 없음"
    return list(frames[0].getlayer(LLDPDU).iterpayloads())


def test_lldp_port_id_is_port_name(pn_dut):
    ports = [t for t in _lldp_tlvs(pn_dut) if isinstance(t, LLDPDUPortID)]
    assert len(ports) == 1 and ports[0].subtype == 7, ports
    pid = bytes(ports[0].id)
    assert pid == b"port-001" or pid.startswith(b"port-001."), pid


def test_lldp_profinet_required_tlvs(pn_dut):
    tlvs = _lldp_tlvs(pn_dut)
    org = {(t.org_code, t.subtype) for t in tlvs if isinstance(t, LLDPDUGenericOrganisationSpecific)}
    missing = {name for name, key in {"PNO Port Status": (0x000ECF, 2), "PNO Chassis MAC": (0x000ECF, 5),
                                      "IEEE 802.3 MAC/PHY": (0x00120F, 1)}.items() if key not in org}
    mgmt = [t for t in tlvs if isinstance(t, LLDPDUManagementAddress)]
    if not mgmt:
        missing.add("Management Address")
    assert not missing, f"없는 TLV: {sorted(missing)} (org TLV {sorted(org)})"


# ---------------------------------------------------------------- RPC
def test_connect_is_answered(pn_dut):
    rsp = rpc_response(pn_dut.rpc(raw(connect_pdu())))
    assert rsp is not None, "Connect 응답 없음"
    assert rsp.ptype == 2  # response


def test_connect_response_pniostatus_ok(pn_dut):
    rsp = rpc_response(pn_dut.rpc(raw(connect_pdu())))
    res = PNIOServiceResPDU(raw(rsp.payload))
    assert res.status == 0


# ---------------------------------------------------------------- RTC1
def is_rtc1(f):
    # VLAN 태그(T12-8)가 붙어도 찾도록 EtherType 대신 ProfinetIO 계층과 FrameID 로 고른다.
    return f.haslayer(ProfinetIO) and 0x8000 <= f[ProfinetIO].frameID <= 0xBFFF


def rtc1_frames(pn, poll_ms=60, **connect_kw):
    pn.rpc(raw(connect_pdu(**connect_kw)))
    out = pn.cmd(f"POLL {poll_ms}")
    return [f for f in tx_frames(out) if is_rtc1(f)]


def c_sdu(f):
    """RTC1 APDU 에서 C_SDU 만 뗀다: [FrameID(2)] C_SDU [CycleCounter(2) DataStatus(1) TransferStatus(1)]."""
    apdu = raw(f[ProfinetIO])
    return apdu[2:-4]


def cycle_counter(f):
    return struct.unpack(">H", raw(f[ProfinetIO])[-4:-2])[0]


def test_rtc1_data_status_run(pn_dut):
    frames = rtc1_frames(pn_dut)
    assert frames, "AR 수립 후 RTC1 프레임 없음"
    tail = raw(frames[-1])[-4:]  # CycleCounter(2) DataStatus(1) TransferStatus(1)
    assert tail[2] == 0x35


def test_rtc1_minimum_frame_length(pn_dut):
    frames = rtc1_frames(pn_dut)
    assert frames
    assert len(raw(frames[-1])) >= 60


def test_rtc1_frame_offsets_follow_iocr(pn_dut):
    pattern = bytes(range(0x10, 0x10 + IO_DATA_LEN))
    pn_dut.cmd("INPUT " + pattern.hex())
    frames = rtc1_frames(pn_dut)
    assert frames, "AR 수립 후 RTC1 프레임 없음"
    sdu = c_sdu(frames[-1])
    assert len(sdu) == C_SDU_LEN, f"C_SDU 길이 {len(sdu)} (IOCR DataLength {C_SDU_LEN})"
    iops_good = 0x80  # DataState=Good
    # DAP·인터페이스·포트 IOPS(@0..@2)의 값은 보지 않는다: 그 서브모듈 ident 는 GSDML 에 아직 없어서
    # (T12-13) 기대 ident 가 추측이고, 불일치면 장치가 IOPS 를 Bad 로 낼 수 있다.
    data_off = IN_LAYOUT_DATA[3][2]
    assert sdu[data_off:data_off + IO_DATA_LEN] == pattern
    assert sdu[data_off + IO_DATA_LEN] == iops_good, "IOPS (1,1)"


def test_rtc1_vlan_priority_tag(pn_dut):
    frames = rtc1_frames(pn_dut)
    assert frames, "AR 수립 후 RTC1 프레임 없음"
    f = frames[-1]
    assert f.haslayer(Dot1Q), "VLAN 태그 없음"
    assert f[Dot1Q].prio == 6 and f[Dot1Q].vlan == 0
    assert f[Dot1Q].type == 0x8892


def test_rtc1_cycle_counter_step(pn_dut):
    frames = rtc1_frames(pn_dut, poll_ms=80, scf=32, rr=16)
    assert len(frames) >= 2, "비교할 RTC1 프레임이 2개 미만"
    steps = {(cycle_counter(b) - cycle_counter(a)) & 0xFFFF for a, b in zip(frames, frames[1:])}
    assert steps == {32 * 16}


def test_rtc1_send_interval_is_negotiated(pn_dut):
    # 16ms 로 협상하고 400ms 동안 센다. 16ms 면 약 25개, 8ms 로 보내면 약 50개.
    frames = rtc1_frames(pn_dut, poll_ms=400, scf=32, rr=16)
    assert 15 <= len(frames) <= 32, f"400ms 동안 RTC1 {len(frames)}개 (16ms 주기면 약 25개)"


# ---------------------------------------------------------------- Connect 응답 블록
def connect_blocks(pn, **connect_kw):
    rsp = rpc_response(pn.rpc(raw(connect_pdu(**connect_kw))))
    assert rsp is not None, "Connect 응답 없음"
    status, blocks = ndr_response(rsp)
    return status, split_blocks(blocks)


# ARServerBlock(0x8106)은 ARProperties.StartupMode=Advanced 일 때만 Connect.res 에 들어간다 (Advanced 에서는 필수,
# Legacy 에서는 넣지 않는다). p-net pf_cmrpc.c "Additional blocks in advanced start mode: {ARServerBlockRes, …}",
# Siemens CM 컨트롤러 cm_cl30.c cm_cl_parse_connect_response: Legacy 에 이 블록이 오면 CM_AR_REASON_PROT 로 AR 중단,
# Advanced 에 없으면 역시 중단. (2026-10-05 오라클 수정: 전에는 Legacy Connect 에 이 블록을 요구했다.)
def test_connect_response_has_ar_server_block(pn_dut):
    status, blocks = connect_blocks(pn_dut, startup_mode=1)
    assert status == 0
    servers = [b for t, b in blocks if t == 0x8106]
    assert len(servers) == 1, f"블록 타입 {[hex(t) for t, _ in blocks]}"
    # ARServerBlock: BlockHeader(6) StationNameLength(2) CMResponderStationName
    name_len = struct.unpack(">H", servers[0][6:8])[0]
    assert servers[0][8:8 + name_len] == b"oracle-dut"


def test_connect_legacy_response_has_no_ar_server_block(pn_dut):
    """Legacy(StartupMode=0) Connect.res 에는 ARServerBlock 이 없어야 한다 (위 근거, Siemens 컨트롤러는 AR 을 끊는다)."""
    status, blocks = connect_blocks(pn_dut, startup_mode=0)
    assert status == 0
    assert 0x8106 not in [t for t, _ in blocks], f"블록 타입 {[hex(t) for t, _ in blocks]}"


def test_connect_response_module_diff_on_wrong_module(pn_dut):
    # GSDML 의 slot 1 모듈은 0x00000010. 없는 모듈 번호를 기대하면 ModuleDiffBlock 으로 알려야 한다.
    status, blocks = connect_blocks(pn_dut, slot1_module=0xDEADBEEF)
    assert status == 0
    assert 0x8104 in [t for t, _ in blocks], f"블록 타입 {[hex(t) for t, _ in blocks]}"


# 2026-12-02 (A20261202-2, #254 제안 10): GSDML (`stacks/profinet/gsdml/`) 은 slot 0 에 DAP subslot 1 (`DAP_VSM`, ident 1),
# 인터페이스 0x8000 (ident 2), Port 0x8001 (`PortSubmoduleItem` 32769, ident 3) 을 정의한다. connect_pdu() 의 ExpectedSubmodule 은
# 이 GSDML 그대로다. 기대와 실장이 같으면 ModuleDiffBlock 을 넣지 않는다 (p-net pf_cmrpc.c `if (nbr_diff_apis > 0)`),
# 그 서브모듈의 IOPS 는 Good (p-net test/utils_for_testing.cpp 는 DAP 1·0x8000·0x8001 을 꽂고 PrmEnd 에서 IOPS GOOD).
# 실장하지 않은 서브모듈은 IdentInfo NO (Wireshark packet-dcerpc-pn-io.c "NoSubmodule").
@known_defect("A20261202-2", "GSDML 의 DAP subslot 1·Port 0x8001 을 꽂지 않아 GSDML 대로 기대한 Connect 에 "
              "ModuleDiff (NoSubmodule 0x9800) 가 나간다")
def test_connect_gsdml_expected_submodules_have_no_module_diff(pn_dut):
    status, blocks = connect_blocks(pn_dut)
    assert status == 0
    assert 0x8104 not in [t for t, _ in blocks], f"블록 타입 {[hex(t) for t, _ in blocks]}"


@known_defect("A20261202-2", "꽂지 않은 DAP subslot 1·Port 0x8001 의 입력 IOPS 가 Bad (0x00)")
def test_rtc1_dap_submodule_iops_good(pn_dut):
    frames = rtc1_frames(pn_dut)
    assert frames, "AR 수립 후 RTC1 프레임 없음"
    sdu = c_sdu(frames[-1])
    got = {(slot, sub): sdu[off] for slot, sub, off in IN_LAYOUT_DATA[:3]}
    assert all(v == 0x80 for v in got.values()), {f"{s}/{hex(b)}": hex(v) for (s, b), v in got.items()}


# ---------------------------------------------------------------- 최소 주기 (T5)
def test_connect_rejects_cycle_below_device_minimum(pn_dut):
    rsp = rpc_response(pn_dut.rpc(raw(connect_pdu(scf=32, rr=4))))
    assert rsp is not None, "Connect 응답 없음"
    status, _ = ndr_response(rsp)
    # ErrorCode2 11 (0x0B) "ReductionRatio": Wireshark packet-pn.c pn_io_error_code2_pnio_2, p-net pf_cmdev.c
    # (MinDeviceInterval > SCF×RR → FAULTY_IOCR_BLOCK_REQ, 11). 0x0E(14) 는 FrameSendOffset 이다 (2026-10-09 정정).
    assert status == 0xDB81020B, f"PNIOStatus {status:08x}"
    out = pn_dut.cmd("POLL 50")
    assert not [f for f in tx_frames(out) if is_rtc1(f)], "거부한 Connect 뒤에 RTC1 을 보낸다"


# IOCRTagHeader 와 AlarmCRTagHeaderHigh/Low 는 사양 고정값이다: IOCR VID 0·우선순위 6 (0xC000), 알람 High 0xC000,
# 알람 Low 0xA000 (VID 0·우선순위 5). 다른 값의 Connect 는 거부한다.
# - p-net src/device/pf_cmdev.c: iocr_tag_header.vlan_id != 0 또는 iocr_user_priority != 6 → CONNECT / PNIO /
#   FAULTY_IOCR_BLOCK_REQ(0x02) / 17, alarm_cr_tag_header_high/low 의 VID·우선순위(6/5) 불일치 → FAULTY_ALARM_BLOCK_REQ(0x04) / 11·12.
#   상수 include/pnet_api.h: CONNECT 0xDB, PNIO 0x81, FAULTY_IOCR_BLOCK_REQ 0x02, FAULTY_ALARM_BLOCK_REQ 0x04.
# - Siemens CM cm_argr.c: IOCRTagHeader != 0xC000 → 17, AlarmCRTagHeaderHigh != 0xC000 → 11, Low != 0xA000 → 12.
# ErrorCode2 번호는 10진이다 (Wireshark packet-pn.c 표): 17 = 0x11, 11 = 0x0B, 12 = 0x0C.
# (2026-10-09 정정: 알람 Low 를 0x12 로 잘못 옮겼었다.)
@pytest.mark.parametrize("kw,expected", [
    (dict(iocr_prio=5), 0xDB810211),          # IOCRTagHeader 0xA000 (우선순위 5)
    (dict(alarm_tag_low=0xC000), 0xDB81040C),  # AlarmCRTagHeaderLow 우선순위 6 → ErrorCode2 12 (0x0C)
    (dict(alarm_tag_high=0xA000), 0xDB81040B), # AlarmCRTagHeaderHigh 우선순위 5 → ErrorCode2 11 (0x0B)
], ids=["iocr-prio5", "alarm-low-prio6", "alarm-high-prio5"])
def test_connect_rejects_nonstandard_tag_header(pn_dut, kw, expected):
    rsp = rpc_response(pn_dut.rpc(raw(connect_pdu(**kw))))
    assert rsp is not None, "Connect 응답 없음"
    status, _ = ndr_response(rsp)
    assert status == expected, f"PNIOStatus {status:08x} (기대 {expected:08x})"


# AlarmCRBlockReq 범위: RTATimeoutFactor 1..100 (×100 ms), RTARetries 3..15. 밖이면 Connect 거부.
# p-net src/device/pf_cmdev.c (AlarmCR 검사): rta_timeout_factor < 1 || > 0x64 → CONNECT / PNIO / FAULTY_ALARM_BLOCK_REQ(0x04) / 7,
# rta_retries < 3 || > 15 → … / 8. TF 0 이면 장치의 알람 ACK 타이머가 꺼진다 (T12-10 재전송이 동작하지 않음).
@known_defect("A20261025-6", "AlarmCRBlockReq 의 RTATimeoutFactor·RTARetries 범위를 보지 않고 Connect 를 받아들인다. "
              "사양: TF 1..100 밖 DB 81 04 07, Retries 3..15 밖 DB 81 04 08")
@pytest.mark.parametrize("kw,expected", [
    (dict(rta_tf=0), 0xDB810407), (dict(rta_tf=101), 0xDB810407),
    (dict(rta_retries=2), 0xDB810408), (dict(rta_retries=16), 0xDB810408),
], ids=["tf0", "tf101", "retries2", "retries16"])
def test_connect_rejects_alarm_cr_out_of_range(pn_dut, kw, expected):
    rsp = rpc_response(pn_dut.rpc(raw(connect_pdu(**kw))))
    assert rsp is not None, "Connect 응답 없음"
    status, _ = ndr_response(rsp)
    assert status == expected, f"PNIOStatus {status:08x} (기대 {expected:08x})"


# ---------------------------------------------------------------- 두 번째 컨트롤러 Connect 거부 (A20261002-1)
OTHER_AR_UUID = "b0b1b2b3-b4b5-b6b7-b8b9-babbbcbdbebf"
OTHER_CM_INITIATOR_OBJECT_UUID = "dea00000-6c97-11d1-8271-00640002abcd"
OTHER_CONTROLLER_MAC = "00:11:22:33:44:66"


def test_connect_second_controller_out_of_ar_resources(pn_dut):
    first = rpc_response(pn_dut.rpc(raw(connect_pdu())))
    assert first is not None and ndr_response(first)[0] == 0, "첫 Connect 가 수립되지 않음"
    # 다른 컨트롤러: ARUUID·CMInitiatorObjectUUID·MAC·스테이션 이름이 모두 다르다.
    # (같은 ARUUID 재사용은 p-net 에서 CMDEV 상태 충돌 DB 81 3D 00 이라 다른 경우다.)
    req = connect_pdu(station=b"other-controller")
    ar = req[ARBlockReq]
    ar.ARUUID = OTHER_AR_UUID
    ar.CMInitiatorObjectUUID = OTHER_CM_INITIATOR_OBJECT_UUID
    ar.CMInitiatorMacAdd = OTHER_CONTROLLER_MAC
    rsp = rpc_response(pn_dut.rpc(raw(req)))
    assert rsp is not None, "두 번째 Connect 응답 없음"
    # PNIOStatus 는 drep 순서 32비트 정수: ErrorCode<<24 | ErrorDecode<<16 | ErrorCode1<<8 | ErrorCode2
    # (Wireshark packet-pn.c dissect_PNIO_status, scapy PNIOServiceResPDU EField, p-net pf_put_pnet_status).
    # 0xDB IODConnectRes, 0x81 PNIO, 0x40 CMRPC, 0x04 Out of AR resources
    # (Wireshark pn_io_error_code2_pnio_64, p-net PNET_ERROR_CODE_2_CMRPC_NO_AR_RESOURCES).
    status, blocks = ndr_response(rsp)
    assert status == 0xDB814004, f"PNIOStatus {status:08x}"
    assert blocks == b"", f"거부 응답에 블록 {blocks.hex()}"
    # 거부는 기존 AR 을 건드리지 않는다: 첫 컨트롤러로 RTC1 이 계속 나간다.
    out = pn_dut.cmd("POLL 60")
    assert [f for f in tx_frames(out) if is_rtc1(f)], "두 번째 Connect 거부 뒤 기존 AR 의 RTC1 이 멈췄다"


# ---------------------------------------------------------------- Record Read/Write (T12-3)
IM0_INDEX = 0xAFF0
IM1_INDEX = 0xAFF1


def record_read(pn, index, seqnum):
    req = IODReadReq(seqNum=seqnum, ARUUID=AR_UUID, API=0, slotNumber=0, subslotNumber=1,
                     index=index, recordDataLength=4096)
    rsp = rpc_response(pn.rpc(raw(pnio_request(2, [req], seqnum=10 + seqnum))))
    assert rsp is not None, "Read 응답 없음"
    return ndr_response(rsp)


def record_write(pn, index, data, seqnum):
    req = IODWriteReq(seqNum=seqnum, ARUUID=AR_UUID, API=0, slotNumber=0, subslotNumber=1,
                      index=index, recordDataLength=len(data)) / data
    rsp = rpc_response(pn.rpc(raw(pnio_request(3, [req], seqnum=10 + seqnum))))
    assert rsp is not None, "Write 응답 없음"
    return ndr_response(rsp)


def read_res_record(blocks):
    """IODReadResHeader(0x8009, 64바이트) 뒤의 레코드 데이터."""
    assert blocks[:2] == b"\x80\x09", f"첫 블록 타입 {blocks[:2].hex()} (IODReadResHeader 0x8009 기대)"
    hdr = IODReadRes(blocks[:64])
    assert hdr.block_length == 60
    return blocks[64:64 + hdr.recordDataLength]


def test_record_read_im0(pn_dut):
    pn_dut.rpc(raw(connect_pdu()))
    status, blocks = record_read(pn_dut, IM0_INDEX, seqnum=1)
    assert status == 0
    im0 = IM0Block(read_res_record(blocks))
    assert im0.block_type == 0x0020
    assert (im0.VendorIDHigh << 8 | im0.VendorIDLow) == 0xABCD


def test_record_read_im0_visible_strings(pn_dut):
    # I&M0 OrderID 는 VisibleString 20옥텟, IM_Serial_Number 는 16옥텟 고정 길이 (Wireshark packet-dcerpc-pn-io.c
    # dissect_IandM0_block: OrderID c8[20], IMSerialNumber c8[16]). VisibleString 은 0x20–0x7E 만 허용하고,
    # 독립 구현 p-net pf_put_str(pf_block_writer.c) 은 짧은 문자열 뒤를 공백으로 채운다 (NUL 을 쓰지 않음).
    # GSDML DeviceAccessPointItem OrderNumber "FB-ARCH-PN-DEV" 와 같은 값이어야 한다.
    pn_dut.rpc(raw(connect_pdu()))
    status, blocks = record_read(pn_dut, IM0_INDEX, seqnum=1)
    assert status == 0
    im0 = IM0Block(read_res_record(blocks))
    assert im0.block_type == 0x0020
    for name, n in (("OrderID", 20), ("IMSerialNumber", 16)):
        v = bytes(getattr(im0, name))
        assert len(v) == n and all(0x20 <= b <= 0x7E for b in v), f"{name} {v!r}"
    assert bytes(im0.OrderID) == b"FB-ARCH-PN-DEV".ljust(20)


def test_record_write_im1_roundtrip(pn_dut):
    pn_dut.rpc(raw(connect_pdu()))
    im1 = raw(IM1Block(IMTagFunction=b"ORACLE-FUNCTION".ljust(32),
                       IMTagLocation=b"ORACLE-LOCATION".ljust(22)))
    status, blocks = record_write(pn_dut, IM1_INDEX, im1, seqnum=1)
    assert status == 0
    assert blocks[:2] == b"\x80\x08", f"첫 블록 타입 {blocks[:2].hex()} (IODWriteResHeader 0x8008 기대)"
    assert IODWriteRes(blocks[:64]).status == 0
    status, blocks = record_read(pn_dut, IM1_INDEX, seqnum=2)
    assert status == 0
    back = IM1Block(read_res_record(blocks))
    assert back.block_type == 0x0021
    assert back.IMTagFunction == b"ORACLE-FUNCTION".ljust(32)
    assert back.IMTagLocation == b"ORACLE-LOCATION".ljust(22)


# ---------------------------------------------------------------- PrmEnd / ApplicationReady (T12-5)
PNIO_CONTROLLER_IF = "dea00002-6c97-11d1-8271-00a02442df7d"


def prm_end(pn):
    req = IODControlReq(ARUUID=AR_UUID, SessionKey=SESSION_KEY, ControlCommand_PrmEnd=1)
    rsp = rpc_response(pn.rpc(raw(pnio_request(4, [req], seqnum=20))))
    assert rsp is not None, "PrmEnd 응답 없음"
    return ndr_response(rsp)


def test_prm_end_response_done(pn_dut):
    pn_dut.rpc(raw(connect_pdu()))
    status, blocks = prm_end(pn_dut)
    assert status == 0
    res = IODControlRes(blocks)
    assert res.block_type == 0x8110
    assert str(res.ARUUID) == AR_UUID and res.SessionKey == SESSION_KEY
    # BlockHeader(6) Padding(2) ARUUID(16) SessionKey(2) AlarmSequenceNumber(2) ControlCommand(2)
    assert raw(res)[28:30] == b"\x00\x08", f"ControlCommand {raw(res)[28:30].hex()} (Done 0x0008 기대)"


def test_application_ready_request(pn_dut):
    pn_dut.rpc(raw(connect_pdu()))
    prm_end(pn_dut)
    pn_dut.cmd("POLL 50")
    sent = [b for tag, b in pn_dut.cmd("TAKE") if tag == "RPCTX"]
    assert sent, "PrmEnd 뒤에 ApplicationReady 요청을 만들지 않는다"
    rpc = DceRpc4(sent[0])
    assert rpc.rpc_vers == 4 and rpc.ptype == 0 and rpc.opnum == 4
    assert str(rpc.object) == CM_INITIATOR_OBJECT_UUID
    assert str(rpc.if_id) == PNIO_CONTROLLER_IF
    fmt = "<" if rpc.endian == 1 else ">"
    stub = raw(rpc.payload)
    args_len = struct.unpack(fmt + "I", stub[4:8])[0]  # 요청 NDR: ArgsMaximum ArgsLength MaxCount Offset ActualCount
    req = IODControlReq(stub[20:20 + args_len])
    assert req.block_type == 0x0112
    assert str(req.ARUUID) == AR_UUID and req.SessionKey == SESSION_KEY
    assert req.ControlCommand_ApplicationReady == 1


# ---------------------------------------------------------------- GSDML (T12-13, T5)
# GSDML 스키마·GSDML Checker 는 오픈소스가 없다. 인수인계 문서 T5·T12-13 (Fable 사양 검토)의
# 기대값만 본다: 필수 요소 존재, DAP MinDeviceInterval, SendClock/ReductionRatio 목록.
GSDML_DIR = REPO / "stacks" / "profinet" / "gsdml"


def gsdml_root():
    files = sorted(GSDML_DIR.glob("GSDML-*.xml"))
    assert len(files) == 1, f"GSDML 파일이 하나가 아니다: {[f.name for f in files]}"
    return ET.parse(files[0]).getroot()


def test_gsdml_required_elements():
    dap = gsdml_root().find(".//{*}DeviceAccessPointItem")
    assert dap is not None
    assert dap.find("{*}VirtualSubmoduleList/{*}VirtualSubmoduleItem") is not None, "DAP VirtualSubmoduleItem"
    sysdef = dap.find("{*}SystemDefinedSubmoduleList")
    assert sysdef is not None, "SystemDefinedSubmoduleList"
    iface = sysdef.find("{*}InterfaceSubmoduleItem")
    assert iface is not None and iface.get("SubslotNumber") == "32768", "InterfaceSubmoduleItem 32768"
    ports = [p.get("SubslotNumber") for p in sysdef.findall("{*}PortSubmoduleItem")]
    assert "32769" in ports, f"PortSubmoduleItem 32769 (있는 것: {ports})"
    assert iface.find("{*}ApplicationRelations/{*}TimingProperties") is not None, "TimingProperties"
    assert dap.find("{*}CertificationInfo") is not None, "CertificationInfo"


def test_gsdml_timing_matches_device_minimum():
    dap = gsdml_root().find(".//{*}DeviceAccessPointItem")
    assert dap.get("MinDeviceInterval") == "256"
    timing = dap.find(".//{*}InterfaceSubmoduleItem/{*}ApplicationRelations/{*}TimingProperties")
    assert timing is not None, "TimingProperties"
    assert timing.get("SendClock", "32").split() == ["32"]
    rrs = [int(v) for v in timing.get("ReductionRatio", "").split()]
    assert rrs, "ReductionRatio 목록 없음"
    for rr in rrs:
        assert rr & (rr - 1) == 0, f"RR {rr} 는 2의 거듭제곱이 아니다"
        assert 32 * rr >= 256, f"RR {rr} → {32 * rr * 31.25 / 1000}ms < 8ms"


# ---------------------------------------------------------------- Connect 응답 블록 형식 (T12-12)
def connect_res_blocks(pn, **connect_kw):
    """Connect 응답의 블록 목록. PNIOStatus 는 보지 않는다 (ArgsLength @4 는 T12-1 과 무관하게 같은 자리)."""
    rsp = rpc_response(pn.rpc(raw(connect_pdu(**connect_kw))))
    assert rsp is not None, "Connect 응답 없음"
    _, blocks = ndr_response(rsp)
    return split_blocks(blocks)


def test_connect_alarm_cr_block_res_length(pn_dut):
    blocks = [b for t, b in connect_res_blocks(pn_dut) if t == 0x8103]
    assert len(blocks) == 1, "AlarmCRBlockRes(0x8103) 없음"
    res = AlarmCRBlockRes(blocks[0])
    assert res.block_length == 8, f"BlockLength {res.block_length}"
    assert res.AlarmCRType == 1


def test_connect_ar_block_res_udp_rt_port(pn_dut):
    blocks = [b for t, b in connect_res_blocks(pn_dut) if t == 0x8101]
    assert len(blocks) == 1, "ARBlockRes(0x8101) 없음"
    res = ARBlockRes(blocks[0])
    assert str(res.ARUUID) == AR_UUID and res.SessionKey == SESSION_KEY
    assert res.CMResponderUDPRTPort == 0x8892, f"CMResponderUDPRTPort 0x{res.CMResponderUDPRTPort:04x}"


# ---------------------------------------------------------------- Alarm RTA-PDU (T12-10)
ALARM_LOW_FID = 0xFE01


def alarm_rta(pn, frame_id=ALARM_LOW_FID):
    """장치가 보낸 알람 프레임의 RTA-PDU (FrameID 뒤). VLAN 태그(T12-8) 유무와 관계없이 ProfinetIO 로 찾는다."""
    out = pn.cmd(f"ALARM {frame_id:04x}")
    frames = [f for f in tx_frames(out)
              if f.haslayer(ProfinetIO) and f[ProfinetIO].frameID == frame_id]
    assert frames, f"FrameID 0x{frame_id:04x} 알람 프레임 없음"
    assert frames[0].dst == CONTROLLER_MAC
    return raw(frames[0][ProfinetIO])[2:]


def test_alarm_rta_pdu_format(pn_dut):
    pn_dut.rpc(raw(connect_pdu()))
    rta = alarm_rta(pn_dut)
    # RTA-PDU 헤더 (scapy PNIORealTimeAcyclicPDUHeader):
    #   AlarmDstEndpoint(2) AlarmSrcEndpoint(2) PDUType(1) AddFlags(1) SendSeqNum(2) AckSeqNum(2) VarPartLen(2)
    # PDUType: Type(DATA=1) 와 Version(1) 두 니블 → 0x11. AddFlags 하위 니블 WindowSize = 1.
    # 헤더는 필드 순서대로 직접 읽는다 (본문이 깨져 있으면 scapy Alarm_Low 전체 해석이 예외로 끝나므로).
    assert rta[4] == 0x11, f"PDUType 0x{rta[4]:02x} (Type DATA=1, Version 1)"
    assert rta[5] & 0x0F == 1, f"AddFlags 0x{rta[5]:02x} (WindowSize=1)"
    var_len = struct.unpack(">H", rta[10:12])[0]  # VarPartLen
    assert 12 + var_len <= len(rta), f"VarPartLen {var_len} > 남은 {len(rta) - 12}"
    block = Alarm_Low(rta[:12 + var_len]).RTA_SDU  # AlarmNotification-Low 블록 (scapy)
    assert block.block_type == 0x0002, f"BlockType 0x{block.block_type:04x} (AlarmNotification-Low 0x0002)"
    assert block.block_length == var_len - 4, f"BlockLength {block.block_length}, VarPartLen {var_len}"


def test_alarm_dst_endpoint_from_alarm_cr_req(pn_dut):
    pn_dut.rpc(raw(connect_pdu(alarm_ref=0x0007)))
    rta = alarm_rta(pn_dut)
    dst = struct.unpack(">H", rta[0:2])[0]  # AlarmDstEndpoint (PNIORealTimeAcyclicPDUHeader 첫 필드)
    assert dst == 0x0007, f"AlarmDstEndpoint {dst}"


# ---------------------------------------------------------------- DCE/RPC 헤더 (T12-14)
EPM_IF = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"
NDR_TRANSFER_SYNTAX = "8a885d04-1ceb-11c9-9fe8-08002b104860"


def cl_header(pdu):
    """CL DCE/RPC 헤더를 drep 대로 읽는다 (drep[0] 상위 니블: 0 = 빅 엔디안, 1 = 리틀 엔디안).

    반환: (ptype, 정수 fmt, fragment length @74, body @80).
    """
    fmt = "<" if pdu[4] >> 4 == 1 else ">"
    frag_len = struct.unpack(fmt + "H", pdu[74:76])[0]
    return pdu[1], fmt, frag_len, pdu[80:]


def raw_rsp(lines):
    for tag, b in lines:
        if tag == "RSP":
            return b
    return None


def test_rpc_big_endian_drep_connect(pn_dut):
    req = connect_pdu()
    req.endian = 0  # drep: 빅 엔디안 정수. scapy 가 RPC 헤더·NDR 을 BE 로 만든다.
    rsp = raw_rsp(pn_dut.rpc(raw(req)))
    assert rsp is not None, "BE drep Connect 응답 없음"
    ptype, fmt, frag_len, body = cl_header(rsp)
    assert ptype == 2
    assert frag_len == len(body), f"fragment length {frag_len}, 실제 body {len(body)}"
    args_len, _, offset, actual = struct.unpack(fmt + "IIII", body[4:20])
    assert offset == 0 and args_len == actual and 20 + args_len <= len(body), \
        f"NDR (drep {fmt}) ArgsLength {args_len} Offset {offset} ActualCount {actual}"
    types = [t for t, _ in split_blocks(body[20:20 + args_len])]
    assert types[:1] == [0x8101], f"블록 타입 {[hex(t) for t in types]}"


def test_rpc_unknown_interface_not_served(pn_dut):
    rd = IODReadReq(seqNum=1, ARUUID=AR_UUID, API=0, slotNumber=0, subslotNumber=1,
                    index=IM0_INDEX, recordDataLength=4096)
    req = pnio_request(2, [rd], seqnum=30)
    req.if_id = "0badc0de-0000-1000-8000-00a02442df7d"
    rsp = raw_rsp(pn_dut.rpc(raw(req)))
    assert rsp is None or rsp[1] in (3, 6), f"ptype {rsp[1]} (fault 3 / reject 6 또는 무응답이어야 한다)"


def test_rpc_epm_lookup_lists_pnio_interface(pn_dut):
    # ept_lookup (EPM v3, opnum 2) 요청 스텁은 scapy msrpce (NDR 32비트) 로 만든다.
    stub = raw(ept_lookup_Request(inquiry_type=0, object=None, Ifid=None, vers_option=1,
                                  entry_handle=NDRContextHandle(), max_ents=4, ndr64=False))
    req = DceRpc4(ptype="request", flags1=0x20, opnum=2, if_id=EPM_IF, if_vers=3,
                  object=str(uuid.UUID(int=0)), act_id=str(uuid.UUID(int=2)), seqnum=1) / stub
    rsp = raw_rsp(pn_dut.rpc(raw(req)))
    assert rsp is not None, "EPM lookup 응답 없음"
    ptype, fmt, _, body = cl_header(rsp)
    assert ptype == 2
    # 응답 스텁을 scapy msrpce 로 NDR 디코드한다: entry_handle(20) num_ents entries[ept_entry_t] status.
    # ept_entry_t = object(16) tower(포인터) annotation(varying char[64]) — tower 는 뒤에 deferred 로 온다
    # (p-net pf_block_writer.c pf_put_tower_entry: referent, annotation offset·length·64바이트, tower 길이 ×2, floor).
    assert fmt == "<", "LE 요청에 LE 응답"
    r = ept_lookup_Response(body, ndr64=False)
    assert r.status == 0, f"ept_lookup status {r.status} (스텁 {body.hex()})"
    assert r.num_ents >= 1, f"num_ents {r.num_ents}"
    towers = []
    for e in r.valueof("entries"):
        octs = bytes(e.valueof("tower").valueof("tower_octet_string"))
        try:
            t = protocol_tower_t(octs)
        except Exception as ex:  # noqa: BLE001 — 깨진 tower 는 판정 실패로 보고한다
            raise AssertionError(f"tower 디코드 실패 {ex}: {octs.hex()}")
        towers.append([(f.protocol_identifier, str(getattr(f, "uuid", "")), getattr(f, "version", None), f.rhs)
                       for f in t.floors])
    # tower floor: 개수·lhs/rhs 길이·버전은 little-endian, 포트·IP 는 big-endian
    # (scapy protocol_tower_t, Wireshark packet-dcerpc-epm.c tvb_get_letohs, p-net LE drep 의 pf_put_rpc_floor_*).
    pnio = [t for t in towers if t and t[0][1] == PNIO_DEVICE_IF]
    assert pnio, f"PNIO Device 인터페이스 tower 없음 {towers}"
    fl = pnio[0]
    assert [f[0] for f in fl] == [0x0D, 0x0D, 0x0A, 0x08, 0x09], f"floor (UUID, NDR, ncadg, UDP, IP) {fl}"
    assert fl[0][2] == 1 and fl[1][1] == NDR_TRANSFER_SYNTAX and fl[1][2] == 2, f"floor 1·2 {fl[:2]}"
    assert fl[3][3] == 34964, f"UDP 포트 {fl[3][3]}"


def test_rpc_fragmented_connect(pn_dut):
    whole = connect_pdu()
    stub = raw(whole.payload)
    cut = (len(stub) // 2) & ~7  # 마지막이 아닌 단편 body 는 8의 배수
    common = dict(ptype="request", opnum=0, if_id=PNIO_DEVICE_IF, object=whole.object,
                  act_id=whole.act_id, seqnum=whole.seqnum)
    # flags1: 0x20 idempotent | 0x08 no fack | 0x04 frag | 0x02 last frag
    first = DceRpc4(flags1=0x2C, fragnum=0, **common) / stub[:cut]
    last = DceRpc4(flags1=0x2E, fragnum=1, **common) / stub[cut:]
    rsp0 = raw_rsp(pn_dut.rpc(raw(first)))
    assert rsp0 is None or rsp0[1] == 9, f"첫 단편에 ptype {rsp0[1]} 로 응답 (무응답 또는 fack 9 여야 한다)"
    rsp = raw_rsp(pn_dut.rpc(raw(last)))
    assert rsp is not None, "마지막 단편 뒤 Connect 응답 없음"
    ptype, fmt, _, body = cl_header(rsp)
    assert ptype == 2
    args_len = struct.unpack(fmt + "I", body[4:8])[0]
    types = [t for t, _ in split_blocks(body[20:20 + args_len])]
    assert types.count(0x8101) == 1 and types.count(0x8102) == 2 and types.count(0x8103) == 1, \
        f"블록 타입 {[hex(t) for t in types]}"


# ---------------------------------------------------------------- DCP Set (T12-16)
DEVICE_MAC = "02:fb:00:00:00:01"  # pn_oracle_pipe 기본 MAC (locally administered)


def dcp_set(pn, blocks, xid):
    """DCP Set.req (FrameID 0xFEFD). scapy ProfinetDCP 요청은 블록 1개만 만들 수 있어 사양대로 직접 인코딩한다.

    DCP 헤더: ServiceID(1)=4 ServiceType(1)=0 Xid(4) Reserved(2) DCPDataLength(2)
    Set 블록: Option(1) Suboption(1) DCPBlockLength(2) BlockQualifier(2)=1 값, 홀수면 패딩 1 (DCPDataLength 에만 포함).
    블록 튜플의 4번째 값을 주면 BlockQualifier 로 쓴다 (ResetToFactory 모드 등).
    반환: 같은 Xid 의 Set.res DCP PDU (FrameID 뒤), 없으면 None.
    """
    body = b""
    for opt, sub, value, *qual in blocks:
        blk = struct.pack(">BBHH", opt, sub, 2 + len(value), qual[0] if qual else 0x0001) + value
        body += blk + (b"\x00" if len(blk) % 2 else b"")
    dcp = struct.pack(">BBIHH", 0x04, 0x00, xid, 0, len(body)) + body
    frame = (Ether(dst=DEVICE_MAC, src=CONTROLLER_MAC, type=0x8892)
             / ProfinetIO(frameID=0xFEFD) / dcp)
    for f in tx_frames(pn.eth(raw(frame))):
        if f.haslayer(ProfinetIO) and f[ProfinetIO].frameID == 0xFEFD:
            p = raw(f[ProfinetIO])[2:]
            if p[0] == 0x04 and struct.unpack(">I", p[2:6])[0] == xid:
                return p
    return None


def dcp_set_results(p):
    """Set.res → (ServiceType, {(Option, Suboption): BlockError}). Control/Response 블록 (5, 4) 만 모은다."""
    dlen = struct.unpack(">H", p[8:10])[0]
    blocks = p[10:10 + dlen]
    out = {}
    off = 0
    while off + 4 <= len(blocks):
        opt, sub, blen = struct.unpack(">BBH", blocks[off:off + 4])
        data = blocks[off + 4:off + 4 + blen]
        if (opt, sub) == (0x05, 0x04) and blen >= 3:
            out[(data[0], data[1])] = data[2]
        off += 4 + blen + (blen & 1)
    return p[1], out


NAME_BLOCK = (0x02, 0x02, b"oracle-set")
IP_BLOCK = (0x01, 0x02, bytes([192, 168, 0, 60, 255, 255, 255, 0, 192, 168, 0, 1]))


def test_dcp_set_answers_every_block(pn_dut):
    p = dcp_set(pn_dut, [NAME_BLOCK, IP_BLOCK], xid=0x5101)
    assert p is not None, "Set.res 없음"
    stype, res = dcp_set_results(p)
    assert stype == 0x01, f"ServiceType {stype}"
    assert res == {(0x02, 0x02): 0x00, (0x01, 0x02): 0x00}, f"응답 블록 {res}"


def test_dcp_set_read_only_block_reports_error(pn_dut):
    p = dcp_set(pn_dut, [(0x02, 0x01, b"OtherVendor")], xid=0x5102)
    assert p is not None, "Set.res 없음"
    _, res = dcp_set_results(p)
    assert (0x02, 0x01) in res, f"DeviceVendor 에 대한 응답 블록 없음 {res}"
    assert res[(0x02, 0x01)] != 0x00


def test_dcp_set_name_during_ar_accepted_and_aborts_ar(pn_dut):
    """AR(ARProperties.RejectDCPsetRequests=0, 기본) 중 다른 이름 Set → 수락, 이름 적용, AR abort.

    근거: p-net pf_cmina.c pf_cmina_dcp_set_ind 의 W_CONNECT 분기 "Case 27, 28 in Profinet 2.4 Table 1096
    CMINA state table — Change name or reset IP — Abort active ARs" (abort 코드
    PNET_ERROR_CODE_2_ABORT_DCP_STATION_NAME_CHANGED 0x1F, pnet_api.h). 거부(0x06)는 AR 이
    RejectDCPsetRequests=1 일 때만이다 (Wireshark packet-dcerpc-pn-io-all.c ARProperties bit 27
    "Accepted"/"Rejected"). AR abort 는 RTC1 이 멈추는 것으로 본다.
    """
    assert rtc1_frames(pn_dut, poll_ms=40), "AR 수립 후 RTC1 프레임 없음"
    p = dcp_set(pn_dut, [NAME_BLOCK], xid=0x5103)
    assert p is not None, "Set.res 없음"
    stype, res = dcp_set_results(p)
    assert stype == 0x01 and res.get((0x02, 0x02)) == 0x00, f"ServiceType {stype}, 응답 블록 {res}"
    assert dcp_name(pn_dut, 0x5104) == NAME_BLOCK[2], "이름이 바뀌지 않음"
    out = pn_dut.cmd("POLL 60")
    assert not [f for f in tx_frames(out) if is_rtc1(f)], "이름 변경 뒤에도 AR 의 RTC1 이 계속 나간다 (abort 안 됨)"


def test_dcp_set_name_rejected_when_ar_rejects_dcp_set(pn_dut):
    req = connect_pdu()
    # ARProperties bit 27 RejectDCPsetRequests. scapy 는 이 비트를 reserved_3 (bit 24..29) 에 둔다.
    req[ARBlockReq].ARProperties_reserved_3 = 0x08
    ar = raw(req[ARBlockReq])
    props = struct.unpack(">I", ar[6 + 2 + 16 + 2 + 6 + 16:6 + 2 + 16 + 2 + 6 + 16 + 4])[0]
    assert props & (1 << 27), f"ARProperties {props:08x}"
    pn_dut.rpc(raw(req))
    p = dcp_set(pn_dut, [NAME_BLOCK], xid=0x5105)
    assert p is not None, "Set.res 없음"
    stype, res = dcp_set_results(p)
    assert stype == 0x01, f"ServiceType {stype}"
    assert res.get((0x02, 0x02)) not in (None, 0x00), f"응답 블록 {res}"
    assert dcp_name(pn_dut, 0x5106) == b"oracle-dut", "거부했는데 이름이 바뀜"
    out = pn_dut.cmd("POLL 60")
    assert [f for f in tx_frames(out) if is_rtc1(f)], "거부한 Set 뒤 AR 의 RTC1 이 멈췄다"


def test_dcp_set_ip_rejected_during_ar(pn_dut):
    """근거: p-net pf_cmina.c "Case 26 in Profinet 2.4 Table 1096 — Change IP, active connection" → 오류.

    BlockError 값은 1차 출처가 없어 0 이 아닌 것만 본다 (의미상 0x06 In operation, SET not possible).
    """
    before = dcp_ip(pn_dut, 0x5107)
    assert rtc1_frames(pn_dut, poll_ms=40), "AR 수립 후 RTC1 프레임 없음"
    p = dcp_set(pn_dut, [IP_BLOCK], xid=0x5108)
    assert p is not None, "Set.res 없음"
    stype, res = dcp_set_results(p)
    assert stype == 0x01, f"ServiceType {stype}"
    assert res.get((0x01, 0x02)) not in (None, 0x00), f"응답 블록 {res}"
    assert dcp_ip(pn_dut, 0x5109) == before, "거부했는데 IP 가 바뀜"
    out = pn_dut.cmd("POLL 60")
    assert [f for f in tx_frames(out) if is_rtc1(f)], "거부한 Set 뒤 AR 의 RTC1 이 멈췄다"


RESET_COMM = (0x05, 0x06, b"", 2 << 1)  # ResetToFactory, BlockQualifier 모드 2 (Reset communication parameter)


def test_dcp_reset_to_factory_communication_parameters(pn_dut):
    """BlockQualifier 의 bit 1..15 가 모드 (Wireshark packet-pn-dcp.c pn_dcp_BlockQualifier: 1 application data,
    2 communication parameter, 3 engineering, 4 all except security, 8 all, 9 reset and restore).

    공장값은 빈 이름·0.0.0.0 이다 (기동 config 값이 아님): p-net pf_cmina_set_default_cfg 의
    "Reset communication parameters" — ip_addr/mask/gateway = 0, station_name memset 0.
    """
    p = dcp_set(pn_dut, [RESET_COMM], xid=0x5111)
    assert p is not None, "Set.res 없음"
    stype, res = dcp_set_results(p)
    assert stype == 0x01 and res.get((0x05, 0x06)) == 0x00, f"ServiceType {stype}, 응답 블록 {res}"
    assert dcp_name(pn_dut, 0x5112) == b"", "이름이 비워지지 않음"
    assert dcp_ip(pn_dut, 0x5113)[0] == "0.0.0.0", "IP 가 0.0.0.0 이 아님"


def test_dcp_reset_to_factory_during_ar_aborts_ar(pn_dut):
    """근거: p-net pf_cmina.c "Case 27, 30 — Reset name or reset to factory — Abort active ARs"
    (PNET_ERROR_CODE_2_ABORT_DCP_RESET_TO_FACTORY 0x20)."""
    assert rtc1_frames(pn_dut, poll_ms=40), "AR 수립 후 RTC1 프레임 없음"
    p = dcp_set(pn_dut, [RESET_COMM], xid=0x5114)
    assert p is not None, "Set.res 없음"
    stype, res = dcp_set_results(p)
    assert stype == 0x01 and res.get((0x05, 0x06)) == 0x00, f"ServiceType {stype}, 응답 블록 {res}"
    out = pn_dut.cmd("POLL 60")
    assert not [f for f in tx_frames(out) if is_rtc1(f)], "ResetToFactory 뒤에도 AR 의 RTC1 이 계속 나간다"


# ---------------------------------------------------------------- DCP Get (A20261003-2)
def dcp_get(pn, selectors, xid):
    """DCP Get.req (FrameID 0xFEFD) → 같은 Xid 의 Get.res 를 scapy ProfinetDCP 로 해석해 돌려준다. 없으면 None.

    Get.req 블록은 길이 필드 없이 Option(1) Suboption(1) 쌍의 목록이다 (Wireshark packet-pn-dcp.c
    dissect_PNDCP_PDU: Get+Request 이면 블록 대신 "Selectors" 로 dissect_PNDCP_Option 만 읽는다).
    scapy ProfinetDCP 요청은 DCPBlockLength 를 붙이므로 사양대로 직접 인코딩한다.
    DCP 헤더: ServiceID(1)=3 ServiceType(1)=0 Xid(4) Reserved(2) DCPDataLength(2).
    Get.res 는 Identify.res 와 같은 DCP 블록 형식이라 scapy dcp_blocks 로 읽는다.
    """
    body = b"".join(struct.pack(">BB", opt, sub) for opt, sub in selectors)
    dcp = struct.pack(">BBIHH", 0x03, 0x00, xid, 0, len(body)) + body
    frame = (Ether(dst=DEVICE_MAC, src=CONTROLLER_MAC, type=0x8892)
             / ProfinetIO(frameID=0xFEFD) / dcp)
    for f in tx_frames(pn.eth(raw(frame))):
        if f.haslayer(ProfinetDCP) and f[ProfinetIO].frameID == 0xFEFD:
            d = f[ProfinetDCP]
            if d.service_id == 0x03 and d.xid == xid:
                return d
    return None


def dcp_block_ids(d):
    return [(b.option, b.sub_option) for b in d.dcp_blocks]


def dcp_name(pn, xid):
    """DCP Get NameOfStation → bytes. 이름 블록이 없거나 길이 0 이면 b""."""
    d = dcp_get(pn, [(0x02, 0x02)], xid)
    assert d is not None, "Get.res 없음"
    for b in d.dcp_blocks:
        if isinstance(b, DCPNameOfStationBlock):
            return bytes(b.name_of_station)
    return b""


def dcp_ip(pn, xid):
    """DCP Get IP Parameter → (ip, netmask, gateway) 문자열."""
    d = dcp_get(pn, [(0x01, 0x02)], xid)
    assert d is not None, "Get.res 없음"
    for b in d.dcp_blocks:
        if isinstance(b, DCPIPBlock):
            return (b.ip, b.netmask, b.gateway)
    raise AssertionError(f"IP 블록 없음 {dcp_block_ids(d)}")


def test_dcp_get_returns_only_requested_blocks(pn_dut):
    # IEC 61158-6-10 DCP Get: 요청한 GetReqBlock(Option, Suboption) 마다 응답 블록 하나.
    # 독립 구현 p-net pf_dcp.c 도 요청 쌍마다 pf_dcp_get_req 를 한 번씩 불러 그 블록만 넣는다.
    cases = [
        ([(0x02, 0x02)], 0x6001),                # NameOfStation 만
        ([(0x01, 0x02)], 0x6002),                # IP Parameter 만
        ([(0x02, 0x02), (0x01, 0x02)], 0x6003),  # 둘
    ]
    for sel, xid in cases:
        d = dcp_get(pn_dut, sel, xid)
        assert d is not None, f"Get.res 없음 (요청 {sel})"
        assert d.service_type == 0x01, f"ServiceType {d.service_type} (요청 {sel})"
        got = dcp_block_ids(d)
        assert sorted(got) == sorted(sel), f"요청 {sel} 에 응답 블록 {got}"
    d = dcp_get(pn_dut, [(0x02, 0x02)], 0x6004)
    assert bytes(d.dcp_blocks[0].name_of_station) == b"oracle-dut"


def test_dcp_get_unsupported_option_reports_block_error(pn_dut):
    # GetNegResBlock = Option Control(0x05), Suboption Response(0x04), DCPBlockLength=3,
    #   ResponseStatus = 요청 Option(1) Suboption(1) BlockError(1) — 블록 앞 BlockInfo 없음.
    # 근거: Wireshark packet-pn-dcp.c dissect_PNDCP_Suboption_Control (PNDCP_SUBOPTION_CONTROL_RESPONSE,
    #   hf_pn_dcp_block_error, pn_dcp_block_error 0x01 "Option unsupp." 0x02 "Suboption unsupp. ..."),
    #   scapy DCPControlBlock (response, response_sub_option, block_error), p-net pf_dcp_get_req 의 GetNegResBlock.
    # 서비스 자체(Get)는 지원하므로 ServiceType 은 Success(1) 이다 (5 는 ServiceID not supported).
    d = dcp_get(pn_dut, [(0x04, 0x01)], 0x6011)
    assert d is not None, "Get.res 없음"
    assert d.service_type == 0x01, f"ServiceType {d.service_type}"
    got = dcp_block_ids(d)
    assert got == [(0x05, 0x04)], f"응답 블록 {got} (Control/Response 하나 기대)"
    blk = d.dcp_blocks[0]
    assert (blk.response, blk.response_sub_option) == (0x04, 0x01), \
        f"ResponseStatus 옵션 {(blk.response, blk.response_sub_option)}"
    assert blk.block_error in (0x01, 0x02), f"BlockError {blk.block_error}"


# ---------------------------------------------------------------- Release (T12-17)
def test_release_standard_block(pn_dut):
    assert rtc1_frames(pn_dut, poll_ms=40), "AR 수립 후 RTC1 프레임 없음"
    rel = IODControlReq(ARUUID=AR_UUID, SessionKey=SESSION_KEY, ControlCommand_Release=1)
    assert raw(rel)[:2] == b"\x01\x14"  # scapy 가 ReleaseBlockReq 0x0114 로 만든다
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(1, [rel], seqnum=40))))
    assert rsp is not None, "Release 응답 없음"
    _, blocks = ndr_response(rsp)
    res = IODControlRes(blocks)
    assert res.block_type == 0x8114, f"블록 0x{res.block_type:04x}"
    assert str(res.ARUUID) == AR_UUID and res.SessionKey == SESSION_KEY
    assert raw(res)[28:30] == b"\x00\x08", f"ControlCommand {raw(res)[28:30].hex()} (Done 0x0008 기대)"
    out = pn_dut.cmd("POLL 60")
    assert not [f for f in tx_frames(out) if is_rtc1(f)], "Release 뒤에도 RTC1 을 보낸다"


# ---------------------------------------------------------------- 미지원 레코드 index (T12-18)
UNSUPPORTED_INDEX = 0x7777  # GSDML 의 slot 1 파라미터 레코드는 index 1 뿐


def test_record_read_unsupported_index_error(pn_dut):
    pn_dut.rpc(raw(connect_pdu()))
    req = IODReadReq(seqNum=1, ARUUID=AR_UUID, API=0, slotNumber=1, subslotNumber=1,
                     index=UNSUPPORTED_INDEX, recordDataLength=4096)
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(2, [req], seqnum=50))))
    assert rsp is not None, "Read 응답 없음"
    status, blocks = ndr_response(rsp)
    assert status == 0xDE80B000, f"PNIOStatus {status:08x}"
    # 에러는 NDR PNIOStatus 로만 알린다. IODReadResHeader 에는 PNIOStatus 필드가 없다 — AdditionalValue1·2 뒤는
    # padding 20 (Wireshark packet-dcerpc-pn-io.c dissect_IODReadResHeader_block dissect_pn_padding 20,
    # p-net pf_block_writer.c pf_put_read_result). PNIOStatus 는 IODWriteResHeader 에만 있다.
    if len(blocks) >= 64 and blocks[:2] == b"\x80\x09":
        hdr = IODReadRes(blocks[:64])
        assert hdr.RWPadding == bytes(20), f"IODReadResHeader padding {hdr.RWPadding.hex()} (0 이어야 한다)"


def test_record_write_unsupported_index_error(pn_dut):
    pn_dut.rpc(raw(connect_pdu()))
    data = b"\x01\x02\x03\x04"
    req = IODWriteReq(seqNum=1, ARUUID=AR_UUID, API=0, slotNumber=1, subslotNumber=1,
                      index=UNSUPPORTED_INDEX, recordDataLength=len(data)) / data
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(3, [req], seqnum=51))))
    assert rsp is not None, "Write 응답 없음"
    status, _ = ndr_response(rsp)
    assert status == 0xDF80B000, f"PNIOStatus {status:08x}"


# ---------------------------------------------------------------- SNMP (T12-19)
SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"


def snmp_get(pn, oid, req_id):
    """SNMPv1 GetRequest (scapy SNMP) 를 UDP 161 페이로드로 넣고 GetResponse PDU 를 scapy 로 해석한다."""
    req = SNMP(version=0, community=b"public",
               PDU=SNMPget(id=req_id, varbindlist=[SNMPvarbind(oid=oid)]))
    b = raw_rsp(pn.cmd("SNMP " + raw(req).hex()))
    assert b is not None, "SNMP 응답 없음"
    rsp = SNMP(b)
    assert isinstance(rsp.PDU, SNMPresponse), f"PDU {type(rsp.PDU).__name__}"
    return rsp.PDU


def test_snmp_request_id_echo(pn_dut):
    pdu = snmp_get(pn_dut, SYS_NAME, req_id=0x1234)
    assert pdu.id.val == 0x1234, f"request-id {pdu.id.val}"


def test_snmp_answers_requested_oid(pn_dut):
    pdu = snmp_get(pn_dut, SYS_DESCR, req_id=1)
    oids = [vb.oid.val for vb in pdu.varbindlist]
    assert oids == [SYS_DESCR], f"varbind OID {oids}"


# ---------------------------------------------------------------- 예제 config ↔ GSDML (T12-21)
GSDML_TYPE_SIZE = {"Unsigned8": 1, "Integer8": 1, "Unsigned16": 2, "Integer16": 2, "Unsigned32": 4,
                   "Integer32": 4, "Float32": 4, "Unsigned64": 8, "Integer64": 8, "Float64": 8}


def gsdml_item_len(d):
    """DataItem 바이트 수: Length 속성 (OctetString 등), 없으면 DataType 의 고정 크기."""
    return int(d.get("Length") or GSDML_TYPE_SIZE[d.get("DataType")])


def gsdml_io_lengths():
    """GSDML IO 서브모듈마다 (입력 바이트, 출력 바이트)."""
    out = set()
    for sub in gsdml_root().findall(".//{*}VirtualSubmoduleItem"):
        io = sub.find("{*}IOData")
        if io is None:
            continue
        n_in = sum(gsdml_item_len(d) for d in io.findall("{*}Input/{*}DataItem"))
        n_out = sum(gsdml_item_len(d) for d in io.findall("{*}Output/{*}DataItem"))
        if n_in or n_out:
            out.add((n_in, n_out))
    return out


def test_example_configs_match_gsdml_io_length():
    lengths = gsdml_io_lengths()
    assert lengths, "GSDML 에 IO 서브모듈이 없다"
    bad = {}
    for path in sorted((REPO / "config").glob("example*profinet*.json")):
        params = json.loads(path.read_text())["protocol_params"]
        pair = (params.get("input_len"), params.get("output_len"))
        if pair not in lengths:
            bad[path.name] = pair
    assert not bad, f"GSDML IO 길이 {sorted(lengths)} 와 다른 config: {bad}"


# ---------------------------------------------------------------- 어댑터 수준 (T12-9, T2)
# pn_oracle_app: fb_api 로 config 를 열고, 어댑터가 만든 스택에 mock Ethernet 을 붙인 DUT.
# cJSON 이 필요해 BUILD_DAEMON=ON 빌드에만 있다. 없으면 dut_path 가 실행 전체를 멈춘다.
class PnApp(PnPipe):
    def __init__(self, config_path):
        exe = dut_path("pn_oracle_app")
        self.proc = subprocess.Popen([str(exe), str(config_path)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, bufsize=1)
        self.startup = self._read_until_end()

    def opened(self):
        return not [x for tag, x in self.startup if tag == "ERR"]


@pytest.fixture
def pn_app(tmp_path):
    apps = []

    def start(protocol_params, points=()):
        cfg = {"protocol": "profinet", "device": {"name": "oracle-app", "role": "server"},
               "cycle_ms": 8, "protocol_params": protocol_params, "points": list(points)}
        path = tmp_path / f"pn_app_{len(apps)}.json"
        path.write_text(json.dumps(cfg))
        app = PnApp(path)
        apps.append(app)
        return app

    yield start
    for a in apps:
        a.close()


APP_BASE_PARAMS = {"iface": "mock", "device_name": "oracle-dut", "vendor_id": 0xABCD, "device_id": 1,
                   "ip": "192.168.0.50", "netmask": "255.255.255.0", "input_len": 32, "output_len": 32,
                   "cycle_us": 8000}


def test_adapter_default_config_accepts_standard_connect(pn_app):
    app = pn_app(dict(APP_BASE_PARAMS))  # security_class / psk_hex 없음
    assert app.opened(), f"기본 config 로 fb_open 실패: {app.startup}"
    frames = rtc1_frames(app, poll_ms=60)
    assert frames, "보안 블록 없는 표준 Connect 뒤에 RTC1 이 없다 (Connect 거부)"


# T2 (PN): 공학값 ↔ 원시값 (T0 A안: 어댑터가 scale/offset 적용). uint16, scale 0.1, byte_offset 0.
# 입력 IOCR 에서 IO 서브모듈 (1,1) 데이터를 FrameOffset 0 에 두어, 고정 배치(현재)와 IOCR 배치(T12-4 수정 후)
# 어느 쪽이든 C_SDU[0:2] 가 이 포인트다.
T2_LAYOUT = (
    [(1, 1, 0), (0, 1, 33), (0, 0x8000, 34), (0, 0x8001, 35)],  # (1,1) 데이터 @0..31 IOPS @32, DAP·IF·포트 IOPS
    [(1, 1, 36)],                                                # 출력 서브모듈 (1,1) 의 IOCS
    OUT_LAYOUT_DATA,
    OUT_LAYOUT_IOCS,
)
T2_POINT = {"name": "level", "access": "read", "data_type": "uint16", "length": 2, "scale": 0.1,
            "address": {"profinet": {"slot": 1, "subslot": 1, "index": 1, "byte_offset": 0, "length": 2}}}


def t2_app(pn_app):
    # security_class 0 을 명시한다 (T12-9 와 섞이지 않게).
    app = pn_app(dict(APP_BASE_PARAMS, security_class=0), [T2_POINT])
    assert app.opened(), f"fb_open 실패: {app.startup}"
    errs = [x for tag, x in app.cmd("WU32 level 300") if tag == "ERR"]
    assert not errs, f"fb_write_u32 실패 {errs}"
    return app


def test_adapter_scaled_point_rtc1_bytes(pn_app):
    app = t2_app(pn_app)
    frames = rtc1_frames(app, poll_ms=60, layout=T2_LAYOUT)
    assert frames, "AR 수립 후 RTC1 프레임 없음"
    assert c_sdu(frames[-1])[0:2] == b"\x0b\xb8", f"IO 데이터 {c_sdu(frames[-1])[0:2].hex()}"


def test_adapter_scaled_point_read_roundtrip(pn_app):
    app = t2_app(pn_app)
    vals = [x for tag, x in app.cmd("RF32 level") if tag == "F32"]
    assert vals, "fb_read_f32 실패"
    v = struct.unpack(">f", vals[0])[0]
    assert abs(v - 300.0) < 1e-3, f"읽은 값 {v}"


# ---------------------------------------------------------------- A20261101-1 DCP Set IP 유효성
# 근거: p-net src/device/pf_cmina.c pf_cmina_dcp_set_ind — IPParameter Set 은 pf_cmina_is_ipsuite_valid 를 통과해야
# 적용되고, 아니면 "Case 10, 22 in Profinet 2.4 Table 1096 CMINA state table" 로 BlockError 0x03 (SUBOPTION_NOT_SET).
# 유효성 규칙 (pf_cmina.c pf_cmina_is_netmask_valid / _ipaddress_valid / _gateway_valid, "Profinet 2.4 4.3.1.4.21.2~5"):
# 넷마스크는 연속 비트, 0.0.0.0/0 외에는 호스트부 0·전부 1 금지, 0.x·127.x·224~255.x 금지, 게이트웨이는 0 이거나 같은 서브넷.
def _suite(ip, mask, gw):
    return bytes(ip) + bytes(mask) + bytes(gw)


INVALID_IP_SUITES = [
    pytest.param(_suite((192, 168, 0, 60), (255, 0, 255, 0), (0, 0, 0, 0)), id="netmask-noncontiguous"),
    pytest.param(_suite((224, 0, 0, 5), (255, 255, 255, 0), (0, 0, 0, 0)), id="ip-multicast"),
    pytest.param(_suite((127, 0, 0, 1), (255, 0, 0, 0), (0, 0, 0, 0)), id="ip-loopback"),
    pytest.param(_suite((192, 168, 0, 255), (255, 255, 255, 0), (0, 0, 0, 0)), id="ip-subnet-broadcast"),
    pytest.param(_suite((192, 168, 0, 0), (255, 255, 255, 0), (0, 0, 0, 0)), id="ip-host-part-zero"),
    pytest.param(_suite((192, 168, 0, 60), (255, 255, 255, 0), (10, 0, 0, 1)), id="gateway-other-subnet"),
]


@known_defect("A20261101-1", "DCP Set IPParameter 가 넷마스크·IP·게이트웨이 유효성을 보지 않고 BlockError 0 으로 적용한다 "
              "(255.0.255.0, 224.0.0.5, 127.0.0.1, 브로드캐스트·네트워크 주소, 다른 서브넷 게이트웨이). "
              "p-net: pf_cmina_is_ipsuite_valid 실패 → BlockError 0x03, IP 유지")
@pytest.mark.parametrize("suite", INVALID_IP_SUITES)
def test_dcp_set_rejects_invalid_ip_suite(pn_dut, suite):
    before = dcp_ip(pn_dut, 0x8101)
    p = dcp_set(pn_dut, [(0x01, 0x02, suite)], xid=0x8102)
    assert p is not None, "Set.res 없음"
    stype, res = dcp_set_results(p)
    assert stype == 0x01, f"ServiceType {stype}"
    assert res.get((0x01, 0x02)) not in (None, 0x00), f"잘못된 IP suite 를 받아들임: 응답 블록 {res}"
    assert dcp_ip(pn_dut, 0x8103) == before, "거부했어야 할 IP suite 가 적용됨"


# ---------------------------------------------------------------- A20261101-2 이름 없는 상태의 LLDP Chassis ID
HELLO_MC = "01:0e:cf:00:00:01"


def _raw_lldp_frames(lines):
    return [b for tag, b in lines if tag == "TX" and b[12:14] == b"\x88\xcc"]


@known_defect("A20261101-2", "NameOfStation 이 비면 Chassis ID TLV 를 subtype 7 + 빈 문자열(TLV 길이 1)로 보낸다. "
              "IEEE 802.1AB chassis ID 는 1..255 옥텟 — Wireshark 는 'Invalid Chassis ID TLV' 로 LLDPDU 전체를 버리고 "
              "scapy strict 해석도 실패한다. p-net: 이름이 없으면 subtype 4 (MAC)")
def test_lldp_chassis_id_without_name_of_station(pn_dut):
    p = dcp_set(pn_dut, [RESET_COMM], xid=0x8201)
    assert p is not None and dcp_set_results(p)[1].get((0x05, 0x06)) == 0x00, "ResetToFactory 실패"
    assert dcp_name(pn_dut, 0x8202) == b"", "이름이 비워지지 않음 (전제)"
    frames = _raw_lldp_frames(pn_dut.cmd("POLL 5300"))  # LLDP 주기 5 s
    assert frames, "ResetToFactory 뒤 5 s 안에 LLDP 송신 없음"
    pdu = frames[-1][14:]
    t_hdr = struct.unpack(">H", pdu[:2])[0]
    assert t_hdr >> 9 == 1, f"첫 TLV type {t_hdr >> 9} (Chassis ID 기대)"
    # Wireshark packet-lldp.c dissect_lldp_chassis_id: dataLen < 2 → "Invalid Chassis ID Length", 이후 TLV 해석 중단.
    assert (t_hdr & 0x1FF) >= 2, f"Chassis ID TLV 길이 {t_hdr & 0x1FF} (subtype 뒤 ID 0 옥텟)"
    assert conf.contribs["LLDP"].strict_mode()
    f = Ether(frames[-1])  # scapy strict 모드 (기본) 해석
    ch = f[LLDPDU].getlayer(LLDPDUChassisID)
    # p-net src/common/pf_lldp.c pf_lldp_get_chassis_id: 이름 길이 0 → PF_LLDP_SUBTYPE_MAC + 장치 MAC.
    assert ch.subtype == 4 and str(ch.id).lower() == DEVICE_MAC, f"Chassis ID subtype {ch.subtype} id {ch.id!r}"


# ---------------------------------------------------------------- A20261101-3 이름 지우기·IP 지우기 Set
NAME_EMPTY = (0x02, 0x02, b"")
IP_RESET = (0x01, 0x02, bytes(12))


@known_defect("A20261101-3", "빈 NameOfStation Set(DCPBlockLength 2, 값 없음)을 BlockError 0x03 으로 거부한다. "
              "p-net pf_cmina_is_stationname_valid: 길이 0 은 유효 ('no station name has been set') → 수락, 이름 비움")
def test_dcp_set_empty_name_of_station_accepted(pn_dut):
    p = dcp_set(pn_dut, [NAME_EMPTY], xid=0x8301)
    assert p is not None, "Set.res 없음"
    stype, res = dcp_set_results(p)
    assert stype == 0x01 and res.get((0x02, 0x02)) == 0x00, f"ServiceType {stype}, 응답 블록 {res}"
    assert dcp_name(pn_dut, 0x8302) == b"", "이름이 비워지지 않음"


@known_defect("A20261101-3", "AR 중 IP 0.0.0.0/0/0 (IP 지우기) Set 을 0x06 으로 거부하고 AR 을 유지한다. "
              "p-net pf_cmina_dcp_set_ind W_CONNECT: have_ip == false → 'Case 27, 28 — Change name or reset IP — "
              "Abort active ARs' (수락 + AR abort). 다른 IP 로의 변경(Case 26 거부)과 다르다")
def test_dcp_set_ip_reset_during_ar_accepted_and_aborts_ar(pn_dut):
    assert rtc1_frames(pn_dut, poll_ms=40), "AR 수립 후 RTC1 프레임 없음"
    p = dcp_set(pn_dut, [IP_RESET], xid=0x8303)
    assert p is not None, "Set.res 없음"
    stype, res = dcp_set_results(p)
    assert stype == 0x01 and res.get((0x01, 0x02)) == 0x00, f"ServiceType {stype}, 응답 블록 {res}"
    assert dcp_ip(pn_dut, 0x8304)[0] == "0.0.0.0", "IP 가 지워지지 않음"
    out = pn_dut.cmd("POLL 60")
    assert not [f for f in tx_frames(out) if is_rtc1(f)], "IP 를 지운 뒤에도 AR 의 RTC1 이 계속 나간다 (abort 안 됨)"


# ---------------------------------------------------------------- A20261101-4 DeviceOptions
@known_defect("A20261101-4", "Identify.res DeviceOptions 가 (1,2) IP·(2,2) 이름 두 쌍뿐이다. 같은 응답에 실린 DeviceVendor·"
              "DeviceID·DeviceRole·MAC·DeviceOptions 와 Set 으로 받는 Signal·ResetToFactory 가 빠짐. "
              "p-net pf_dcp.c device_options[] 는 지원 옵션 전부를 나열한다")
def test_dcp_identify_device_options_lists_supported_options(pn_dut):
    f = identify_all(pn_dut)
    assert f is not None, "Identify.Res 없음"
    blocks = f["ProfinetDCP"].dcp_blocks
    opts = [b for b in blocks if isinstance(b, DCPDeviceOptionsBlock)]
    assert len(opts) == 1, f"DeviceOptions 블록 {len(opts)}개"
    listed = {(o.option, o.sub_option) for o in opts[0].device_options}
    carried = {(b.option, b.sub_option) for b in blocks}
    # 이 장치가 Set 으로 받는 Control 서브옵션 (test_pn_oracle 의 ResetToFactory·Signal 동작): 5/3 Signal, 5/6 ResetToFactory.
    required = carried | {(0x05, 0x03), (0x05, 0x06)}
    missing = sorted(required - listed)
    assert not missing, f"DeviceOptions 에 없는 (Option, Suboption): {missing} (목록 {sorted(listed)})"


# ---------------------------------------------------------------- A20261101-5 Hello 목적지
@known_defect("A20261101-5", "DCP Hello.req 를 Identify 멀티캐스트 01:0e:cf:00:00:00 으로 보낸다. "
              "p-net pf_dcp.c dcp_mc_addr_hello = 01:0e:cf:00:00:01 (Hello 수신도 이 주소만 받는다)")
def test_dcp_hello_destination_is_hello_multicast(pn_dut):
    # 지금 장치는 DCP Set 으로 IP 가 바뀌면 Hello 를 보낸다. Hello 를 아예 보내지 않는 구현이면 이 검사는 통과한다
    # (보낼 때의 목적지만 본다). Hello 를 보내는 시점(기동 시 DeviceInitiative)은 "확인 필요".
    body = struct.pack(">BBHH", 0x01, 0x02, 14, 0x0001) + bytes([192, 168, 0, 61, 255, 255, 255, 0, 0, 0, 0, 0])
    dcp = struct.pack(">BBIHH", 0x04, 0x00, 0x8501, 0, len(body)) + body
    out = pn_dut.eth(raw(Ether(dst=DEVICE_MAC, src=CONTROLLER_MAC, type=0x8892) / ProfinetIO(frameID=0xFEFD) / dcp))
    sets = [f for f in tx_frames(out) if f.haslayer(ProfinetIO) and f[ProfinetIO].frameID == 0xFEFD]
    assert sets, "Set.res 없음 (요청 형식 확인)"
    hellos = [f for f in tx_frames(out) if f.haslayer(ProfinetIO) and f[ProfinetIO].frameID == 0xFEFC]
    bad = [f.dst for f in hellos if f.dst.lower() != HELLO_MC]
    assert not bad, f"Hello 목적지 {bad} ({HELLO_MC} 기대)"


# ---------------------------------------------------------------- SNMP·LLDP CC-B 범위 (A20261103, 담당자 결정 2026-11-03)
# 근거: p-net src/common/pf_snmp.h — PROFINET 장치의 SNMP 변수는 MIB-II (RFC 3418), LLDP-MIB (IEEE 802.1AB),
# LLDP-EXT-DOT3-MIB, LLDP-EXT-PNO-MIB 에 있고 PN-Topology 6.2 가 사용을 정한다. p-net 은 외부 SNMP 에이전트(net-snmp)에
# 이 변수들을 넘긴다. OID 는 SNMPv2-MIB / LLDP-MIB 원문 (system 1~7, lldpLocalSystemData 1.0.8802.1.1.2.1.3,
# lldpRemTable 1.0.8802.1.1.2.1.4.1).
LLDP_LOC = "1.0.8802.1.1.2.1.3"
LLDP_REM_CHASSIS_ID = "1.0.8802.1.1.2.1.4.1.1.5"   # lldpRemEntry 5 (INDEX lldpRemTimeMark, lldpRemLocalPortNum, lldpRemIndex)
SYSTEM = "1.3.6.1.2.1.1"


def snmp_ask(pn, pdu, version=1):
    """SNMP 요청을 UDP 161 페이로드로 넣고 응답을 scapy SNMP 로 돌려준다. 응답이 없으면 None."""
    b = raw_rsp(pn.cmd("SNMP " + raw(SNMP(version=version, community=b"public", PDU=pdu)).hex()))
    return SNMP(b) if b is not None else None


@known_defect("A20261103-1", "SNMPv2c GetBulkRequest(0xA5)에 응답하지 않는다 (v2c 매니저의 bulk walk 가 시간 초과). "
              "net-snmp 에이전트 (agent/snmp_agent.c SNMP_MSG_GETBULK) 는 처리한다")
def test_snmp_v2c_getbulk_answered(pn_dut):
    r = snmp_ask(pn_dut, SNMPbulk(id=0x51, non_repeaters=0, max_repetitions=4,
                                  varbindlist=[SNMPvarbind(oid=SYSTEM)]))
    assert r is not None, "GetBulk 응답 없음"
    assert r.version.val == 1 and isinstance(r.PDU, SNMPresponse), f"version {r.version.val} PDU {type(r.PDU).__name__}"
    assert r.PDU.id.val == 0x51 and r.PDU.error.val == 0, f"id {r.PDU.id.val} error {r.PDU.error.val}"
    oids = [vb.oid.val for vb in r.PDU.varbindlist]
    assert oids and oids[0].startswith(SYSTEM + "."), f"varbind OID {oids}"


@known_defect("A20261103-2", "MIB-II system 그룹 중 sysName.0 만 있다 (sysDescr·sysObjectID·sysUpTime·sysContact·"
              "sysLocation·sysServices 는 noSuchName). p-net pf_snmp.h + SNMPv2-MIB system 1~7")
def test_snmp_mib2_system_group(pn_dut):
    oids = [f"{SYSTEM}.{n}.0" for n in range(1, 8)]
    r = snmp_ask(pn_dut, SNMPget(id=0x52, varbindlist=[SNMPvarbind(oid=o) for o in oids]), version=0)
    assert r is not None, "Get 응답 없음"
    assert r.PDU.error.val == 0, f"error {r.PDU.error.val} index {r.PDU.error_index.val}"
    got = {vb.oid.val: type(vb.value).__name__ for vb in r.PDU.varbindlist}
    assert list(got) == oids, f"varbind OID {list(got)}"
    # SNMPv2-MIB SYNTAX: sysDescr DisplayString, sysObjectID OBJECT IDENTIFIER, sysUpTime TimeTicks, sysServices INTEGER
    assert got[oids[1]] == "ASN1_OID" and got[oids[2]] == "ASN1_TIME_TICKS", f"type {got}"


@known_defect("A20261103-2", "sysContact.0 / sysLocation.0 Set 을 받지 않는다. SNMPv2-MIB MAX-ACCESS read-write, "
              "p-net pf_snmp.h 는 setter 를 둔다 (영구 저장은 T12-20 과 같은 방식)")
def test_snmp_mib2_syscontact_set(pn_dut):
    contact = "1.3.6.1.2.1.1.4.0"
    r = snmp_ask(pn_dut, SNMPset(id=0x53, varbindlist=[SNMPvarbind(oid=contact, value=b"oracle@example")]), version=0)
    assert r is not None and r.PDU.error.val == 0, f"Set 응답 {None if r is None else r.PDU.error.val}"
    r = snmp_ask(pn_dut, SNMPget(id=0x54, varbindlist=[SNMPvarbind(oid=contact)]), version=0)
    assert r is not None and r.PDU.error.val == 0, "Get 실패"
    assert bytes(r.PDU.varbindlist[0].value.val) == b"oracle@example", f"sysContact {r.PDU.varbindlist[0].value!r}"


@known_defect("A20261103-3", "LLDP-MIB lldpLocalSystemData 가 없다. 송신 LLDPDU 의 Chassis ID·Port ID 를 "
              "lldpLocChassisId.0 / lldpLocPortId.<port> 로 읽을 수 있어야 한다 (p-net pf_snmp.h, LLDP-MIB)")
def test_snmp_lldp_local_matches_lldpdu(pn_dut):
    frames = _raw_lldp_frames(pn_dut.cmd("POLL 5300"))  # LLDP 주기 5 s
    assert frames, "LLDP 송신 없음"
    f = Ether(frames[-1])
    ch = f[LLDPDU].getlayer(LLDPDUChassisID)
    pt = f[LLDPDU].getlayer(LLDPDUPortID)
    r = snmp_ask(pn_dut, SNMPget(id=0x55, varbindlist=[SNMPvarbind(oid=f"{LLDP_LOC}.1.0"),
                                                       SNMPvarbind(oid=f"{LLDP_LOC}.2.0")]), version=0)
    assert r is not None and r.PDU.error.val == 0, f"lldpLocChassisId 응답 {None if r is None else r.PDU.error.val}"
    subtype, cid = (vb.value.val for vb in r.PDU.varbindlist)
    assert int(subtype) == ch.subtype and bytes(cid) == raw(ch)[3:], f"lldpLocChassisId {subtype} {bytes(cid)!r}"
    # lldpLocPortTable 은 lldpLocPortNum 으로 색인된다. 첫 행을 GetNext 로 찾는다.
    r = snmp_ask(pn_dut, SNMPnext(id=0x56, varbindlist=[SNMPvarbind(oid=f"{LLDP_LOC}.7.1.3")]), version=0)
    assert r is not None and r.PDU.error.val == 0, "lldpLocPortId GetNext 실패"
    vb = r.PDU.varbindlist[0]
    assert vb.oid.val.startswith(f"{LLDP_LOC}.7.1.3."), f"OID {vb.oid.val}"
    assert bytes(vb.value.val) == raw(pt)[3:], f"lldpLocPortId {bytes(vb.value.val)!r} (LLDPDU {raw(pt)[3:]!r})"


@known_defect("A20261103-4", "LLDP 를 수신하지 않는다 (0x88CC 프레임을 버림). 이웃의 LLDPDU 가 lldpRemTable 에 "
              "나타나야 한다 (PN-Topology, p-net pf_lldp.c 수신 + pf_snmp.h lldpRem*)")
def test_lldp_neighbor_in_rem_table(pn_dut):
    neighbor = (Ether(dst="01:80:c2:00:00:0e", src="00:11:22:33:44:77", type=0x88CC)
                / LLDPDU() / LLDPDUChassisID(subtype=7, id=b"neighbor-sw")
                / LLDPDUPortID(subtype=7, id=b"port-003")
                / LLDPDUTimeToLive(ttl=120) / LLDPDUEndOfLLDPDU())
    pn_dut.eth(raw(neighbor))
    r = snmp_ask(pn_dut, SNMPnext(id=0x57, varbindlist=[SNMPvarbind(oid=LLDP_REM_CHASSIS_ID)]), version=0)
    assert r is not None and r.PDU.error.val == 0, f"lldpRemChassisId GetNext {None if r is None else r.PDU.error.val}"
    vb = r.PDU.varbindlist[0]
    assert vb.oid.val.startswith(LLDP_REM_CHASSIS_ID + "."), f"이웃 행 없음: OID {vb.oid.val}"
    assert bytes(vb.value.val) == b"neighbor-sw", f"lldpRemChassisId {vb.value!r}"


# ---------------------------------------------------------------- 감사 2026-11-08 PROFINET RPC·레코드 (A20261108-1 ~ -4)
# 근거: p-net master src/device/pf_cmrpc.c (opnum 5 Read Implicit, ControlCommand, AR UUID unknown), pf_fspm.c (I&M Write),
# Wireshark plugins/epan/profinet/packet-dcerpc-pn-io.c (opnum 5 "Read Implicit"), packet-pn.c (ErrorCode1/2 표).
A1108_NIL_UUID = "00000000-0000-0000-0000-000000000000"
A1108_IM2_INDEX = 0xAFF2


def a1108_im_block(btype, payload):
    """I&M 레코드 = BlockHeader(BlockType, BlockLength = 2 + payload, Version 1.0) + payload."""
    return struct.pack(">HHBB", btype, 2 + len(payload), 1, 0) + payload


def a1108_write(pn, index, data, aruuid=AR_UUID, seqnum=1):
    req = IODWriteReq(seqNum=seqnum, ARUUID=aruuid, API=0, slotNumber=0, subslotNumber=1,
                      index=index, recordDataLength=len(data)) / data
    return rpc_response(pn.rpc(raw(pnio_request(3, [req], seqnum=60 + seqnum))))


# ---------------------------------------------------------------- A20261108-1 Read Implicit (opnum 5)
@known_defect("A20261108-1", "Read Implicit (opnum 5) 에 응답하지 않는다 (-ENOSYS). AR 없이 I&M0 를 읽는 엔지니어링 툴·"
              "컨트롤러가 시간 초과. Wireshark pn_io_dissectors opnum 5, p-net pf_cmrpc.c PF_RPC_DEV_OPNUM_READ_IMPLICIT")
def test_record_read_implicit_im0_without_ar(pn_dut):
    # AR 없이(Connect 전), ARUUID = NIL 인 IODReadReq 를 opnum 5 로 보낸다. TargetARUUID(RWPadding 앞 16) 도 NIL.
    # p-net pf_cmrpc_rm_read_ind: NIL ARUUID + opnum 5 → implicit AR (p_ar NULL) 로 pf_cmrdr_rm_read_ind 가 I&M0 를 읽는다.
    req = IODReadReq(seqNum=1, ARUUID=A1108_NIL_UUID, API=0, slotNumber=0, subslotNumber=1,
                     index=IM0_INDEX, recordDataLength=4096)
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(5, [req], seqnum=70))))
    assert rsp is not None, "Read Implicit (opnum 5) 응답 없음"
    assert rsp.opnum == 5, f"응답 opnum {rsp.opnum}"
    status, blocks = ndr_response(rsp)
    assert status == 0, f"PNIOStatus {status:08x}"
    im0 = IM0Block(read_res_record(blocks))
    assert im0.block_type == 0x0020
    assert (im0.VendorIDHigh << 8 | im0.VendorIDLow) == 0xABCD


# ---------------------------------------------------------------- A20261108-2 I&M Write 접근·길이 규칙
@known_defect("A20261108-2", "I&M0 Write 를 성공(PNIOStatus 0)으로 응답한다. I&M0 는 읽기 전용 — "
              "p-net pf_fspm.c PF_IDX_SUB_IM_0 'read-only' → DF 80 B6 00 (access denied)")
def test_record_write_im0_access_denied(pn_dut):
    pn_dut.rpc(raw(connect_pdu()))
    rsp = a1108_write(pn_dut, IM0_INDEX, raw(IM0Block()))
    assert rsp is not None, "Write 응답 없음"
    status, _ = ndr_response(rsp)
    # 0xDF Write, 0x80 PNIORW, 0xB6 access denied (Wireshark packet-pn.c, p-net PNET_ERROR_CODE_1_ACC_ACCESS_DENIED)
    assert status == 0xDF80B600, f"PNIOStatus {status:08x}"


A1108_IM_BAD_LENGTH = [
    # (index, 레코드 바이트, 설명) — BlockHeader 뒤 길이: I&M1 54, I&M2 16 (p-net pf_fspm.c, Wireshark dissect_IandM1/2_block)
    (IM1_INDEX, a1108_im_block(0x0021, b"F" * 10), "I&M1 payload 10"),
    (IM1_INDEX, a1108_im_block(0x0021, b"F" * 32 + b"L" * 22 + b"XXXXX"), "I&M1 payload 59"),
    (A1108_IM2_INDEX, a1108_im_block(0x0022, b"2026-11-08 12:0"), "I&M2 payload 15"),
]


@known_defect("A20261108-2", "I&M1–4 Write 의 길이를 보지 않는다 (짧으면 공백·0 으로 채우고, 길면 잘라서 성공). "
              "p-net pf_fspm.c: BlockHeader 뒤 길이가 I&M1 54 / I&M2 16 / I&M3 54 / I&M4 54 가 아니면 DF 80 B1 00")
@pytest.mark.parametrize("index,data,desc", A1108_IM_BAD_LENGTH, ids=[d for _, _, d in A1108_IM_BAD_LENGTH])
def test_record_write_im_wrong_length_error(pn_dut, index, data, desc):
    pn_dut.rpc(raw(connect_pdu()))
    rsp = a1108_write(pn_dut, index, data)
    assert rsp is not None, "Write 응답 없음"
    status, _ = ndr_response(rsp)
    # 0xDF Write, 0x80 PNIORW, 0xB1 write length error (p-net PNET_ERROR_CODE_1_ACC_WRITE_LENGTH_ERROR)
    assert status == 0xDF80B100, f"{desc}: PNIOStatus {status:08x}"


# ---------------------------------------------------------------- A20261108-3 Control ControlCommand 검사
A1108_BAD_CONTROL = [
    ({"ControlCommand_PrmEnd": 1, "ControlCommand_Done": 1}, "PrmEnd+Done 0x0009"),
    ({"ControlCommand_ApplicationReady": 1}, "ApplicationReady 0x0002"),
    ({"ControlCommand_Release": 1}, "Release 0x0004"),
    ({}, "none 0x0000"),
]


@known_defect("A20261108-3", "IODControlReq(0x0110) 의 ControlCommand 를 보지 않고 무엇이든 Done 으로 응답한다 "
              "(PrmEnd 비트가 아니면 아무것도 하지 않음). p-net pf_cmrpc.c DControl 'wrong bit pattern' → DD 81 14 08")
@pytest.mark.parametrize("cmd,desc", A1108_BAD_CONTROL, ids=[d for _, d in A1108_BAD_CONTROL])
def test_control_rejects_wrong_control_command(pn_dut, cmd, desc):
    pn_dut.rpc(raw(connect_pdu()))
    # block_type 를 0x0110 (PrmEnd 의 IODControlReq) 으로 고정한다. scapy 는 비워 두면 명령 비트로 블록 타입을 고른다.
    req = IODControlReq(block_type=0x0110, ARUUID=AR_UUID, SessionKey=SESSION_KEY, **cmd)
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(4, [req], seqnum=80))))
    assert rsp is not None, "Control 응답 없음"
    status, blocks = ndr_response(rsp)
    # 0xDD Control, 0x81 PNIO, 0x14 "IODControl: Faulty ControlBlockConnect", 0x08 "Error in Parameter ControlCommand"
    # (Wireshark packet-pn.c pn_io_error_code1_pnio / pn_io_error_code2_pnio_20, p-net PNET_ERROR_CODE_1_DCTRL_FAULTY_CONNECT,
    #  PNET_ERROR_CODE_2_DCTRL_FAULTY_CONNECT_CONTROLCOMMAND). 에러면 IODControlRes 를 싣지 않는다 (p-net pf_cmrpc_rm_dcontrol_rsp).
    assert status == 0xDD811408, f"{desc}: PNIOStatus {status:08x}, 블록 {[hex(t) for t, _ in split_blocks(blocks)]}"
    assert not [t for t, _ in split_blocks(blocks) if t == 0x8110], f"{desc}: 에러인데 IODControlRes(Done) 를 보냄"


# ---------------------------------------------------------------- A20261108-4 AR UUID unknown
def _a1108_release_req(aruuid):
    return IODControlReq(ARUUID=aruuid, SessionKey=SESSION_KEY, ControlCommand_Release=1)  # scapy → 0x0114


@known_defect("A20261108-4", "AR 이 없을 때 Release 에 성공(PNIOStatus 0) + 블록 아닌 4바이트 00000000 으로 응답한다. "
              "p-net pf_cmrpc_rm_release_ind: AR 을 못 찾으면 DC 81 40 05 (CMRPC AR UUID unknown)")
def test_release_without_ar_ar_uuid_unknown(pn_dut):
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(1, [_a1108_release_req(AR_UUID)], seqnum=90))))
    assert rsp is not None, "Release 응답 없음"
    status, blocks = ndr_response(rsp)
    assert status == 0xDC814005, f"PNIOStatus {status:08x}, 블록 {blocks.hex()}"


A1108_UNKNOWN_AR = [
    (1, lambda: _a1108_release_req(OTHER_AR_UUID), 0xDC814005, "Release"),
    (4, lambda: IODControlReq(ARUUID=OTHER_AR_UUID, SessionKey=SESSION_KEY, ControlCommand_PrmEnd=1), 0xDD814005,
     "Control"),
    (3, lambda: IODWriteReq(seqNum=1, ARUUID=OTHER_AR_UUID, API=0, slotNumber=0, subslotNumber=1, index=IM1_INDEX,
                            recordDataLength=60) / raw(IM1Block()), 0xDF814005, "Write"),
]


@known_defect("A20261108-4", "AR 이 있는 동안 다른 ARUUID 의 Release·Control·Write 를 응답 없이 버린다 (-EPERM). "
              "p-net pf_cmrpc.c: AR 을 못 찾으면 DC/DD/DF 81 40 05 로 응답 (Wireshark CMRPC ErrorCode2 5 'AR UUID unknown')")
@pytest.mark.parametrize("opnum,mk,expected,desc", A1108_UNKNOWN_AR, ids=[d for *_, d in A1108_UNKNOWN_AR])
def test_rpc_unknown_ar_uuid_error_response(pn_dut, opnum, mk, expected, desc):
    pn_dut.rpc(raw(connect_pdu()))
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(opnum, [mk()], seqnum=91))))
    assert rsp is not None, f"{desc}: 모르는 ARUUID 에 응답 없음"
    status, _ = ndr_response(rsp)
    assert status == expected, f"{desc}: PNIOStatus {status:08x}"
    # 모르는 ARUUID 의 요청은 기존 AR 을 건드리지 않는다.
    out = pn_dut.cmd("POLL 60")
    assert [f for f in tx_frames(out) if is_rtc1(f)], f"{desc}: 거부 뒤 기존 AR 의 RTC1 이 멈췄다"


# ---------------------------------------------------------------- 담당자 결정 2026-11-10 (A20261110-2, -3)
# 근거: p-net master src/device/pf_cmrpc.c pf_cmrpc_rm_read_ind — NIL ARUUID 는 Read Implicit(opnum 5) 에서만 허용
# (opnum 2 면 PNET_ERROR_CODE_1_CONN_FAULTY_FAULTY_RECORD 0x08 / CMRPC_AR_UUID_UNKNOWN 0x05 → DE 81 08 05),
# AR 이 없는 opnum 2 Read 는 CMRPC 0x40 / CMRPC_IOCR_MISSING 0x02 → DE 81 40 02. AR 을 못 찾은 DControl·Write 는
# DD/DF 81 40 05 (pf_cmrpc_rm_dcontrol_ind, pf_cmrpc_perform_one_write). 상수 include/pnet_api.h.
# 담당자 결정 (2026-11-10): AR 없는 opnum 2 Read 는 Read Implicit (A20261108-1) 이 들어온 뒤 거부한다.
# 거부는 무응답이 아니라 에러 PNIOStatus 로 알린다 (fail-closed = 실행하지 않음). 보고서 20261110-owner-decisions.md.
A1110_OPNUM2_NO_AR = [
    ("00000000-0000-0000-0000-000000000000", 0xDE810805, "NIL ARUUID"),
    (AR_UUID, 0xDE814002, "unknown ARUUID"),
]


@known_defect("A20261110-2", "AR 없는 Read(opnum 2) 를 받아 레코드를 돌려준다 (보안 결정 G4 의 관용). 담당자 결정 2026-11-10: "
              "Read Implicit 뒤 거부 — p-net: NIL ARUUID DE 81 08 05, AR 없음 DE 81 40 02")
@pytest.mark.parametrize("aruuid,expected,desc", A1110_OPNUM2_NO_AR, ids=[d for *_, d in A1110_OPNUM2_NO_AR])
def test_record_read_opnum2_without_ar_rejected(pn_dut, aruuid, expected, desc):
    req = IODReadReq(seqNum=1, ARUUID=aruuid, API=0, slotNumber=0, subslotNumber=1,
                     index=IM0_INDEX, recordDataLength=4096)
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(2, [req], seqnum=95))))
    assert rsp is not None, f"{desc}: 응답 없음 (에러 응답이어야 한다)"
    status, blocks = ndr_response(rsp)
    assert status == expected, f"{desc}: PNIOStatus {status:08x}, 블록 {blocks[:8].hex()}"


A1110_NO_AR = [
    (4, lambda: IODControlReq(ARUUID=AR_UUID, SessionKey=SESSION_KEY, ControlCommand_PrmEnd=1), 0xDD814005, "Control"),
    (3, lambda: IODWriteReq(seqNum=1, ARUUID=AR_UUID, API=0, slotNumber=0, subslotNumber=1, index=IM1_INDEX,
                            recordDataLength=60) / raw(IM1Block()), 0xDF814005, "Write"),
]


@known_defect("A20261110-3", "AR 이 없을 때 Control·Write 를 응답 없이 버린다. 담당자 결정 2026-11-10: 에러 응답 — "
              "p-net 은 AR 을 못 찾으면 DD/DF 81 40 05")
@pytest.mark.parametrize("opnum,mk,expected,desc", A1110_NO_AR, ids=[d for *_, d in A1110_NO_AR])
def test_rpc_without_ar_error_response(pn_dut, opnum, mk, expected, desc):
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(opnum, [mk()], seqnum=96))))
    assert rsp is not None, f"{desc}: AR 없는 요청에 응답 없음"
    status, _ = ndr_response(rsp)
    assert status == expected, f"{desc}: PNIOStatus {status:08x}"


@known_defect("A20261110-3", "AR 이 있는 동안 다른 ARUUID 의 Read(opnum 2) 를 응답 없이 버린다. 담당자 결정 2026-11-10: 에러 응답 — "
              "p-net 은 AR 을 못 찾은 opnum 2 Read 에 DE 81 40 02")
def test_read_other_ar_uuid_during_ar_error_response(pn_dut):
    pn_dut.rpc(raw(connect_pdu()))
    req = IODReadReq(seqNum=1, ARUUID=OTHER_AR_UUID, API=0, slotNumber=0, subslotNumber=1,
                     index=IM0_INDEX, recordDataLength=4096)
    rsp = rpc_response(pn_dut.rpc(raw(pnio_request(2, [req], seqnum=97))))
    assert rsp is not None, "다른 ARUUID 의 Read 에 응답 없음"
    status, _ = ndr_response(rsp)
    assert status == 0xDE814002, f"PNIOStatus {status:08x}"
    out = pn_dut.cmd("POLL 60")
    assert [f for f in tx_frames(out) if is_rtc1(f)], "거부 뒤 기존 AR 의 RTC1 이 멈췄다"




# ---------------------------------------------------------------- 감사 2026-11-15 PROFINET RT·알람 (A20261115-1 ~ -5)
# 근거: p-net master 1c3b0b4 src/common/pf_cpm_driver_sw.c pf_cpm_c_data_ind (O→T 수신 검사), src/common/pf_cpm.c
# (pf_cpm_check_cycle / pf_cpm_check_src_addr / buffer_length), src/common/pf_alarm.c (APMR 수신 검사, 중복 DATA 재ACK,
# ERR-RTA → AR abort), Wireshark master f07cf797 plugins/epan/profinet/packet-pn-rt.c (DataStatus·TransferStatus),
# packet-dcerpc-pn-io.c dissect_PNIO_RTA (RTA-PDU 형식).
# O→T 프레임: [FrameID 0x8000] C_SDU(40) [CycleCounter(2) DataStatus(1) TransferStatus(1)], 출력 (1,1) 데이터 @0..31.
from scapy.packet import Raw  # noqa: E402

A1115_HOLD = 10  # WatchdogFactor·DataHoldFactor 10 → 10 × 16 ms = 160 ms (ETH 명령 하나가 약 50 ms 걸린다)
A1115_CTRL_ALARM_REF = 0x0007  # 컨트롤러 LocalAlarmReference (장치 알람의 AlarmDstEndpoint)
A1115_OUT_POINT = {"name": "out0", "access": "write", "data_type": "uint16", "length": 2,
                   "address": {"profinet": {"slot": 1, "subslot": 1, "index": 1, "byte_offset": 0, "length": 2}}}


def a1115_oto(dev_mac, cycle, data, ds=0x35, ts=0, src=CONTROLLER_MAC, csdu_len=C_SDU_LEN):
    """컨트롤러 → 장치 RTC1 (출력 IOCR FrameID 0x8000, 802.1Q 우선순위 6)."""
    sdu = bytearray(csdu_len)
    sdu[0:len(data)] = data
    if csdu_len >= 37:
        sdu[32] = 0x80             # IOPS (1,1) Good
        sdu[33:37] = b"\x80" * 4   # 입력 쪽 서브모듈 4개의 IOCS
    apdu = struct.pack(">H", 0x8000) + bytes(sdu) + struct.pack(">HBB", cycle, ds, ts)
    return raw(Ether(dst=dev_mac, src=src) / Dot1Q(prio=6, vlan=0, type=0x8892) / Raw(apdu))


def a1115_rta(dev_mac, dst_ep, src_ep, pdu_type, add_flags, send_seq, ack_seq, var=b"",
              frame_id=ALARM_LOW_FID, src=CONTROLLER_MAC):
    """RTA-PDU (Wireshark dissect_PNIO_RTA 순서): Dst(2) Src(2) PDUType(1) AddFlags(1) SendSeq(2) AckSeq(2) VarPartLen(2)."""
    rta = struct.pack(">HHBBHHH", dst_ep, src_ep, pdu_type, add_flags, send_seq, ack_seq, len(var)) + var
    prio = 5 if frame_id == ALARM_LOW_FID else 6
    return raw(Ether(dst=dev_mac, src=src) / Dot1Q(prio=prio, vlan=0, type=0x8892)
               / Raw(struct.pack(">H", frame_id) + rta))


def a1115_connect(pn, **kw):
    """Connect 후 (장치 LocalAlarmReference, 장치 MAC). MAC 은 장치가 보낸 RTC1 의 송신 주소."""
    rsp = rpc_response(pn.rpc(raw(connect_pdu(**kw))))
    assert rsp is not None, "Connect 응답 없음"
    status, blocks = ndr_response(rsp)
    assert status == 0, f"Connect PNIOStatus {status:08x}"
    alarm = [AlarmCRBlockRes(b) for t, b in split_blocks(blocks) if t == 0x8103]
    assert alarm, "AlarmCRBlockRes 없음"
    frames = [f for f in tx_frames(pn.cmd("POLL 40")) if is_rtc1(f)]
    assert frames, "Connect 뒤 RTC1 없음"
    return alarm[0].LocalAlarmReference, frames[-1].src


def a1115_rta_frames(lines, frame_id=ALARM_LOW_FID):
    """장치가 보낸 RTA-PDU 목록 (FrameID 뒤 바이트)."""
    return [raw(f[ProfinetIO])[2:] for f in tx_frames(lines)
            if f.haslayer(ProfinetIO) and f[ProfinetIO].frameID == frame_id]


def a1115_out0(app):
    vals = [x for tag, x in app.cmd("RF32 out0") if tag == "F32"]
    assert vals, "fb_read_f32(out0) 실패"
    return int(struct.unpack(">f", vals[0])[0])


def a1115_app_after_good_frame(pn_app):
    """어댑터 DUT 에 Connect 하고 정상 O→T (CycleCounter 0x0100, out0 = 0x1234) 하나를 넣는다."""
    app = pn_app(dict(APP_BASE_PARAMS, security_class=0), [A1115_OUT_POINT])
    assert app.opened(), f"fb_open 실패: {app.startup}"
    _, dev_mac = a1115_connect(app, hold=A1115_HOLD)
    app.eth(a1115_oto(dev_mac, 0x0100, b"\x12\x34"))
    assert a1115_out0(app) == 0x1234, "정상 O→T 의 출력이 출력 이미지에 들어가지 않았다 (전제 실패)"
    return app, dev_mac


# ---------------------------------------------------------------- A20261115-1 O→T DataValid·CycleCounter
# p-net pf_cpm_driver_sw.c:330-386: update_data = frame_structure && c_sdu_structure && data_valid && (primary||backup),
# dht_reload = frame_structure && c_sdu_structure && (data_valid || backup). c_sdu_structure 는 pf_cpm.c:181-193
# pf_cpm_check_cycle — CycleCounter 차이가 1..61440 일 때만 새 프레임. DataStatus bit 2 DataValid (Wireshark packet-pn-rt.c:188, :226).
A1115_BAD_C_SDU = [
    (dict(cycle=0x0100), "stale-cycle"),          # 직전과 같은 CycleCounter (중복·재전송 프레임)
    (dict(cycle=0x0200, ds=0x31), "data-invalid"),  # DataStatus 0x31: Primary·Run·OK, DataValid=0
]


@pytest.mark.parametrize("kw,desc", A1115_BAD_C_SDU, ids=[d for _, d in A1115_BAD_C_SDU])
def test_oto_invalid_c_sdu_not_applied(pn_app, kw, desc):
    app, dev_mac = a1115_app_after_good_frame(pn_app)
    app.eth(a1115_oto(dev_mac, data=b"\x56\x78", **kw))
    got = a1115_out0(app)
    assert got == 0x1234, f"{desc}: 출력 이미지가 0x{got:04x} 로 바뀌었다 (0x1234 유지 기대)"


@pytest.mark.parametrize("kw,desc", A1115_BAD_C_SDU, ids=[d for _, d in A1115_BAD_C_SDU])
def test_oto_invalid_c_sdu_does_not_hold_ar(pn_dut, kw, desc):
    _, dev_mac = a1115_connect(pn_dut, hold=A1115_HOLD)
    # 1단계 (대조): CycleCounter 가 늘어나는 정상 프레임 4개 (약 200 ms > 160 ms) 동안 AR 이 유지되어야 한다.
    for i in range(4):
        out = pn_dut.eth(a1115_oto(dev_mac, 0x0100 + 0x200 * i, b"\x12\x34"))
    assert [f for f in tx_frames(out) if is_rtc1(f)], "정상 O→T 를 받는 동안 AR 이 끊겼다 (전제 실패)"
    last = 0x0100 + 0x200 * 3
    # 2단계: 나쁜 프레임만 약 300 ms (data-hold 160 ms 의 2배 가까이). 장치는 data-hold 만료로 AR 을 끊어야 한다.
    seen = []
    for i in range(6):
        cyc = last if desc == "stale-cycle" else last + 0x200 * (i + 1)
        seen += pn_dut.eth(a1115_oto(dev_mac, cyc, b"\x56\x78", ds=kw.get("ds", 0x35)))
    tail = pn_dut.cmd("POLL 60")
    errs = [r for r in a1115_rta_frames(seen + tail) if r[4] == 0x14]  # ERR-RTA v1
    assert errs, f"{desc}: 나쁜 O→T 만 받는데 data-hold 만료 abort (ERR-RTA) 가 없다"
    assert errs[0][12:16] == bytes([0xCF, 0x81, 0xFD, 0x05]), f"ERR-RTA PNIOStatus {errs[0][12:16].hex()}"
    assert not [f for f in tx_frames(tail) if is_rtc1(f)], f"{desc}: abort 뒤에도 RTC1 이 나간다"


# ---------------------------------------------------------------- A20261115-2 O→T 프레임 구조 (송신 MAC, TransferStatus, 길이)
# p-net pf_cpm_driver_sw.c:337-341 frame_structure = TransferStatus == 0 && 송신 MAC == CMInitiatorMacAdd
# (pf_cpm.c:195-210, :251-256) && 길이 == 헤더 + C_SDU(IOCR DataLength) + 4 (pf_cpm.c:262-268). 아니면 갱신·DHT 리로드 없음.
# Wireshark packet-pn-rt.c:1121-1124 TransferStatus != 0 → "ignore this frame".
A1115_BAD_FRAME = [
    (dict(src=OTHER_CONTROLLER_MAC), "other-src-mac"),  # AR 의 CMInitiatorMacAdd 가 아닌 송신자
    (dict(ts=0x01), "transfer-status"),                # TransferStatus != 0
    (dict(csdu_len=20), "short-c-sdu"),                # C_SDU 20 (IOCR DataLength 40)
]


@known_defect("A20261115-2", "O→T RTC1 의 송신 MAC·TransferStatus·길이를 보지 않는다. 다른 스테이션의 프레임이나 길이가 틀린 "
              "프레임도 출력 이미지에 쓰고 data-hold 를 리로드한다. p-net pf_cpm_c_data_ind frame_structure")
@pytest.mark.parametrize("kw,desc", A1115_BAD_FRAME, ids=[d for _, d in A1115_BAD_FRAME])
def test_oto_bad_frame_structure_not_applied(pn_app, kw, desc):
    app, dev_mac = a1115_app_after_good_frame(pn_app)
    app.eth(a1115_oto(dev_mac, 0x0200, b"\x56\x78", **kw))
    got = a1115_out0(app)
    assert got == 0x1234, f"{desc}: 출력 이미지가 0x{got:04x} 로 바뀌었다 (0x1234 유지 기대)"


# ---------------------------------------------------------------- A20261115-3 컨트롤러 ERR-RTA
# p-net pf_alarm.c:2235-2275 ERR-RTA-PDU (VarPartLen 4) 수신 → pf_alarm_error_ind (:330-350) → pf_cmsu_alarm_error_ind
# (src/device/pf_cmsu.c:309-318) → pf_cmdev_state_ind(PNET_EVENT_ABORT). Wireshark dissect_PNIO_RTA case 4 ERR-RTA + PNIOStatus.
@known_defect("A20261115-3", "컨트롤러가 보낸 ERR-RTA-PDU 를 무시해 AR 을 유지한다 (RTC1 계속 송신). "
              "p-net pf_alarm.c: ERR-RTA 수신 → AR abort")
def test_alarm_err_rta_from_controller_aborts_ar(pn_dut):
    dev_ref, dev_mac = a1115_connect(pn_dut, alarm_ref=A1115_CTRL_ALARM_REF)
    err = a1115_rta(dev_mac, dev_ref, A1115_CTRL_ALARM_REF, 0x14, 0x01, 0xFFFF, 0xFFFE,
                    var=bytes([0xCF, 0x81, 0xFD, 0x0D]))  # RTA error / PNIO / RTA_ERR_CLS_PROTOCOL / ABORT_AR_ABORT_REQ
    pn_dut.eth(err)
    out = pn_dut.cmd("POLL 60")
    assert not [f for f in tx_frames(out) if is_rtc1(f)], "ERR-RTA 를 받은 뒤에도 RTC1 이 나간다 (AR 유지)"


# ---------------------------------------------------------------- A20261115-4 중복 DATA-RTA 재ACK
# p-net pf_alarm.c:1972-1979: SendSeqNum == exp_seq_count_o (이미 받은 DATA 의 재전송, 장치 ACK 유실) 이면 같은 ACK 를 다시 보낸다
# (pf_alarm_apmr_send_ack :1721-1740 — SendSeq = send_seq_count_o, AckSeq = exp_seq_count_o).
def a1115_alarm_ack_low():
    """AlarmAck-Low 블록 (0x8002): AlarmType(2) API(4) Slot(2) Subslot(2) AlarmSpecifier(2) PNIOStatus(4)."""
    body = struct.pack(">HIHHHI", 0x0001, 0, 0, 1, 0, 0)
    return struct.pack(">HHBB", 0x8002, 2 + len(body), 1, 0) + body


@known_defect("A20261115-4", "컨트롤러가 같은 DATA-RTA 를 다시 보내면 (장치 ACK 유실) ACK 를 다시 보내지 않는다. "
              "컨트롤러는 재전송 끝에 AR 을 끊는다. p-net pf_alarm.c: exp_seq_count_o 와 같으면 ACK 재송신")
def test_alarm_duplicate_data_rta_re_acked(pn_dut):
    dev_ref, dev_mac = a1115_connect(pn_dut, alarm_ref=A1115_CTRL_ALARM_REF)
    pn_dut.cmd(f"ALARM {ALARM_LOW_FID:04x}")  # 장치 DATA SendSeq 0xFFFF
    pn_dut.eth(a1115_rta(dev_mac, dev_ref, A1115_CTRL_ALARM_REF, 0x13, 0x01, 0xFFFE, 0xFFFF))  # 컨트롤러 TACK
    data = a1115_rta(dev_mac, dev_ref, A1115_CTRL_ALARM_REF, 0x11, 0x11, 0xFFFF, 0xFFFF, var=a1115_alarm_ack_low())

    def acks(lines):
        return [r for r in a1115_rta_frames(lines) if r[4] == 0x13]

    first = acks(pn_dut.eth(data))
    assert first, "첫 AlarmAck DATA-RTA 에 ACK-RTA 가 없다 (전제 실패)"
    assert struct.unpack(">H", first[0][8:10])[0] == 0xFFFF, f"ACK AckSeqNum {first[0][8:10].hex()}"
    again = acks(pn_dut.eth(data))  # 같은 SendSeqNum 0xFFFF 재전송
    assert again, "재전송된 DATA-RTA (SendSeqNum 0xFFFF) 에 ACK-RTA 를 다시 보내지 않는다"
    assert again[0][:12] == first[0][:12], f"재ACK {again[0][:12].hex()} != 첫 ACK {first[0][:12].hex()}"


# ---------------------------------------------------------------- A20261115-5 알람 수신 송신자 검사
# p-net pf_alarm.c:786-806: 알람 프레임은 AR 의 CMInitiatorMacAdd (apmx.da, :1030-1033) 에서, AlarmSrcEndpoint 가 컨트롤러
# LocalAlarmReference (apmx.dst_ref, :1036) 일 때만 받는다. 아니면 버린다 → 장치의 대기 중 DATA 는 ACK 되지 않고 재전송된다.
# 주의: 이 테스트는 장치의 ACK 타이머·재전송이 돌아야 판정된다. tests/oracle/dut/pn_oracle_pipe.c 의 mock_send 가 바이트 수를
# 돌려주면 pn_sec.c 가 송신 실패로 보고 타이머를 켜지 않으므로, mock_send 는 성공 = 0 을 돌려줘야 한다 (감사 보고서 "오라클 하네스").
A1115_SPOOF_ACK = [
    (dict(src=OTHER_CONTROLLER_MAC), A1115_CTRL_ALARM_REF, "other-src-mac"),
    (dict(), 0x0005, "other-src-endpoint"),
]


@known_defect("A20261115-5", "알람 프레임의 송신 MAC·AlarmSrcEndpoint 를 보지 않는다. 다른 스테이션(또는 다른 endpoint)의 ACK-RTA 가 "
              "장치의 대기 중 알람을 확인 처리해 재전송이 멈춘다. p-net pf_alarm_apmr_frame_handler")
@pytest.mark.parametrize("kw,src_ep,desc", A1115_SPOOF_ACK, ids=[d for *_, d in A1115_SPOOF_ACK])
def test_alarm_ack_from_wrong_source_ignored(pn_dut, kw, src_ep, desc):
    dev_ref, dev_mac = a1115_connect(pn_dut, alarm_ref=A1115_CTRL_ALARM_REF)
    sent = [r for r in a1115_rta_frames(pn_dut.cmd(f"ALARM {ALARM_LOW_FID:04x}")) if r[4] == 0x11]
    assert sent, "알람 DATA-RTA 없음 (전제 실패)"
    seq = struct.unpack(">H", sent[0][6:8])[0]
    out = pn_dut.eth(a1115_rta(dev_mac, dev_ref, src_ep, 0x13, 0x01, 0xFFFE, seq, **kw))
    out += pn_dut.cmd("POLL 150")  # RTATimeoutFactor 1 = 100 ms 뒤 재전송
    retx = [r for r in a1115_rta_frames(out) if r[4] == 0x11 and struct.unpack(">H", r[6:8])[0] == seq]
    assert retx, f"{desc}: AR 컨트롤러가 아닌 ACK-RTA 로 대기 중 알람(SendSeq 0x{seq:04x})의 재전송이 멈췄다"


# ---------------------------------------------------------------- 어댑터 최소 주기 (A20261220-3)
# 인수인계 T5: 데몬은 cycle_ms 마다 poll_cycle 을 돌리므로 실제 최소 송신 간격은 cycle_ms 다. PN 은 IOCR 주기
# (SCF×RR×31.25 µs) 가 장치 최소 주기보다 짧은 Connect 를 PNIO 에러 DB 81 02 0B (ErrorCode2 11, p-net pf_cmdev.c
# MinDeviceInterval 검사) 로 거부해야 한다. 스택의 최소 주기는 cfg.cycle_us 인데, 어댑터가 그것을 protocol_params.cycle_us
# (기본 8000) 에서만 정하고 cycle_ms 를 보지 않는다 (#314 의 set_cycle_ms 콜백을 PN 어댑터가 쓰지 않음). EIP A20261017-1 과 같은 유형.
def _pn_cycle_app(tmp_path, cycle_ms, **params):
    p = dict(APP_BASE_PARAMS, security_class=0, **params)
    if "cycle_us" not in params:
        p.pop("cycle_us")
    cfg = {"protocol": "profinet", "device": {"name": "oracle-app", "role": "server"},
           "cycle_ms": cycle_ms, "protocol_params": p, "points": []}
    path = tmp_path / f"pn_cycle_{cycle_ms}_{len(params)}.json"
    path.write_text(json.dumps(cfg))
    return PnApp(path)


@known_defect("A20261220-3", "PN 어댑터가 최소 주기를 protocol_params.cycle_us(기본 8000)에서만 정한다. cycle_ms 16 에서 "
              "8 ms Connect(SCF 32×RR 8) 를 수락한다. 사양·T5 는 최소 주기 = cycle_ms 로 DB 81 02 0B")
def test_adapter_min_cycle_follows_cycle_ms(tmp_path):
    app = _pn_cycle_app(tmp_path, 16)
    try:
        assert app.opened(), app.startup
        rsp = rpc_response(app.rpc(raw(connect_pdu(scf=32, rr=8))))
        assert rsp is not None, "Connect 응답 없음"
        status, _ = ndr_response(rsp)
        assert status == 0xDB81020B, f"PNIOStatus {status:08x}"
    finally:
        app.close()


# 대조군 (지금도 통과): cycle_us 16000 을 명시하면 같은 Connect 를 거부한다 — 어댑터→스택 경로 자체는 맞다.
def test_adapter_min_cycle_from_cycle_us_param(tmp_path):
    app = _pn_cycle_app(tmp_path, 16, cycle_us=16000)
    try:
        assert app.opened(), app.startup
        status, _ = ndr_response(rpc_response(app.rpc(raw(connect_pdu(scf=32, rr=8)))))
        assert status == 0xDB81020B, f"PNIOStatus {status:08x}"
    finally:
        app.close()


# 대조군 (지금도 통과): cycle_ms 16 에서 16 ms Connect (SCF 32×RR 16) 는 받는다.
def test_adapter_cycle_ms_16_accepts_16ms_connect(tmp_path):
    app = _pn_cycle_app(tmp_path, 16)
    try:
        assert app.opened(), app.startup
        assert rtc1_frames(app, scf=32, rr=16), "16 ms Connect 뒤 RTC1 없음"
    finally:
        app.close()

