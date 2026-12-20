# 2026-12-19 — 제안 선별 (#312 "발견한 다른 문제")

- 기준 커밋: `main` `6188a4f` (#312 병합 직후).
- 출처: #312 (큐 85, A20261018-2) PR 본문 "발견한 다른 문제" 1.
- 판단: 검증 담당 (루틴 직접, 문서 대조).
- 결과: 새 큐 없음. 큐 151 (EIP·PN 문서) 비고에 위치를 붙인다.

## 큐 151 보강 — `docs/protocols/ethernetip.md` 의 Class 1 연결 크기 서술 (#312 뒤 낡음)

#312 뒤 스택은 O→T `asm+2` (modeless)·`asm+6` (Run/Idle), T→O `asm+2` 만 받고 나머지는 `0x01/0x0109`
(`eip_cm.c` `o2t_size_ok`·`t2o_size_ok`). CTT 플러그인 기본 크기와 시나리오·`examples/sw_master.py` 도 `+2` 로 보낸다.
문서는 그 전 동작을 적는다:
- `:1172-1173` — "O→T 크기는 Assembly, Assembly+2, Assembly+6 … T→O 는 Assembly 또는 Assembly+2".
- `:1534` — Forward Open 판정 순서 4번 "O→T 크기 == asm, asm+2, asm+6 … T→O == asm 또는 asm+2".
- `:2335-2337` — CTT FO 의 O→T 기본 크기 = output_size (seq 미포함), "CTT 자체가 저장소 형식에 맞춰져 5.6.4 문제를 잡지 못한다".
- `:2345-2350` — `assembly_fo_io.yaml` 예시의 `o2t_size: 8`·`t2o_size: 32` (#312 에서 `+2` 로 바뀜).
- `:2721` — 편차 표 D1 "asm / asm+2 / asm+6 수락".
