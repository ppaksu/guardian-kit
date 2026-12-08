# Guardian Kit

솔라나 프로토콜의 위험한 운영 변경을 **즉시 실행하지 못하게 지연**하고, 독립 guardian이 그 사이 승인하거나 거부할 수 있게 하는 도구입니다. 감시 워커는 제안과 체인 상태를 확인해 정책에 맞는 변경만 승인하고, 미승인 변경은 취소합니다. 워커가 중단돼도 온체인 Ack가 없으면 보호 대상 변경은 실행되지 않습니다.

현재 보호 대상은 loader-v3 프로그램 업그레이드, 검토된 ABI의 DeFi 운영 설정, Token-2022 전송 수수료 설정입니다. 보호하려는 권한이 실제로 Guardian Kit 가드를 거쳐야 효과가 있습니다.

## 실행과 시연

저장소 루트에서 실행합니다. `./guk`는 이 저장소의 CLI 실행 스크립트이며, 전역 설치 명령이 아닙니다. 빌드는 macOS, Agave/Solana CLI·SBF 도구 2.1.21, Rust/Cargo, Python 3가 필요합니다.

```sh
bash scripts/build-submission.sh --check
bash scripts/build-submission.sh
```

통제된 Devnet 공격·정상 운영 시연 명령은 [TRUSTKIT 시연 저장소](https://github.com/ppaksu/trustkit-attack-demo)에 공개했습니다. 시연에는 실서비스 자금을 사용하지 않습니다.

## 프로그램 연결

연결 대상은 **업그레이드 가능한 loader-v3 프로그램**이어야 하고, 가드 프로그램은 업그레이드 권한이 제거된 불변 프로그램이어야 합니다. `R1`~`R3`은 서로 다른 복구 키의 공개주소입니다. 연결 명령은 대상별 `.gf.local.json`을 만들며, 키 파일과 이 설정 파일은 Git에 올리지 않습니다. 여러 대상을 관리할 때는 `GF_CONFIG=/path/to/context.json`으로 설정 파일을 구분합니다.

현재 업그레이드 권한이 로컬 키에 있다면:

```sh
./guk setup RPC_URL GUARD_PROGRAM TARGET_PROGRAM --payer PAYER.json --guardian GUARDIAN.json --upgrade-authority CURRENT_AUTHORITY.json
./guk connect inspect
./guk connect plan worker/policy.local.json DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3
./guk onboard worker/policy.local.json DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3 --apply
./guk connect verify worker/policy.local.json --expect DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3
```

`inspect`와 `plan`은 읽기 전용입니다. `onboard --apply`가 현재 권한자의 서명으로 업그레이드 권한을 가드 PDA에 넘깁니다. `verify`가 확정된 온체인 권한과 역할을 대조합니다. 응답이 아직 확정되지 않았거나 서로 다르면 연결 완료로 판정하지 않습니다.

반환 후 같은 가드 프로그램 ID의 config PDA는 종료 상태로 남아 재사용하지 않습니다. 다시 연결하려면 새 불변 가드 프로그램 ID로 `./guk setup`부터 진행해야 합니다.

현재 권한이 **Squads v4 vault**에 있다면 멀티시그 승인을 건너뛸 수 없습니다:

```sh
./guk setup RPC_URL GUARD_PROGRAM TARGET_PROGRAM --payer SQUADS_MEMBER.json --guardian GUARDIAN.json
./guk connect inspect --squads MULTISIG VAULT_INDEX
./guk connect plan worker/policy.local.json DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3 --squads MULTISIG VAULT_INDEX
./guk connect propose-squads worker/policy.local.json DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3 --squads MULTISIG VAULT_INDEX
# Squads에서 제안을 승인하고 실행합니다.
./guk connect verify worker/policy.local.json --squads MULTISIG VAULT_INDEX --expect DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3 --write-policy
```

`--write-policy`는 검증이 통과한 뒤에만 워커 정책을 새로 만듭니다. 이미 있는 정책 파일은 덮어쓰지 않습니다. Squads의 멤버·threshold·config authority·time lock은 `plan` 출력에서 확인해야 합니다.

## 주요 운영 명령

| 작업 | 명령 |
| --- | --- |
| 제안 상태 확인 | `./guk status ID` |
| 업그레이드 제안 | `./guk propose FROZEN_BUFFER` |
| guardian 승인·거부 | `./guk ack ID BUFFER_SHA256 UNTIL_SLOT` / `./guk cancel ID` |
| 지연 후 업그레이드 실행 | `./guk execute ID` |
| 권한 반환 요청·조회 | `./guk return-propose RECIPIENT_ADDRESS` / `./guk return-status` |
| 권한 반환 승인·거부 | `./guk return-ack NONCE RECIPIENT_ADDRESS UNTIL_SLOT` / `./guk return-cancel` |
| 권한 반환 실행 | `./guk return-execute [RECIPIENT_KEYPAIR]` |

업그레이드 버퍼는 제안 전에 가드 PDA 권한으로 고정해야 합니다. guardian Ack는 제안 ID·코드 해시·만료 슬롯에 묶이고, 권한 반환 Ack는 수령인·nonce에 묶입니다. 반환에는 온체인 지연과 **수령인의 서명**이 필요하며, 반환 뒤 해당 가드 인스턴스는 종료됩니다.

역할을 즉시 교체할 때 proposer 또는 복구 위원을 바꾸려면 **현재 proposer도 서명**해야 합니다. 복구가 대기 중이면 즉시 교체는 막히며, guardian의 명시적 거부 또는 지연 복구 완료 후 다시 시도할 수 있습니다. proposer 키를 잃었다면 2명의 복구 위원이 참여하는 지연 복구를 사용해야 하며, 이 경로는 guardian도 함께 교체합니다.

Squads vault가 proposer이면 `./guk connect propose-upgrade-squads BUFFER --squads MULTISIG VAULT_INDEX` 또는 `./guk connect propose-return-squads RECIPIENT --squads MULTISIG VAULT_INDEX`로 제안을 올린 뒤 Squads에서 승인·실행합니다. 반환 수령인이 Squads vault 자체일 때는 `./guk connect propose-return-execute-squads --squads MULTISIG VAULT_INDEX`로 실행 제안을 만들고, Squads 승인·time lock 대기가 끝난 **뒤** guardian Ack를 보내 실행합니다. Ack가 만료되면 갱신해야 합니다.

## DeFi 설정과 워커

참조 DeFi 어댑터는 담보 등록, 오라클 주소, 출금 한도 변경을 보호합니다. 적용 전에는 대상과 가드의 ELF를 검토해야 합니다. 아래는 지원되는 참조 `demo` 대상의 연결·운영 형식이며, 다른 프로토콜에 그대로 사용할 수 있다는 뜻은 아닙니다. 전체 명령은 `./guk config help`에서 볼 수 있습니다.

```sh
./guk config onboard RPC_URL CONFIG_GUARD TARGET_PROGRAM STATE ADMIN.json GUARDIAN.json DELAY_SLOTS worker/policy.local.json R1 R2 R3 RECOVERY_DELAY_SLOTS --target-kind demo --target-elf REVIEWED_TARGET.so --guard-elf REVIEWED_GUARD.so --apply
./guk config state
./guk config approval-request KIND VALUE UNTIL_SLOT .gf-approval-request.json
./guk config approval-review .gf-approval-request.json
./guk config approval-sign .gf-approval-request.json OPERATOR_1.json .gf-approval-signed-1.json
./guk config approval-sign .gf-approval-signed-1.json OPERATOR_2.json .gf-approval-signed-2.json
./guk config allow-next .gf-approval-signed-2.json
./guk config propose KIND VALUE
./guk config ack ID UNTIL_SLOT    # 또는 ./guk config veto ID
./guk config execute ID

worker/target/debug/guardian-feed-worker worker/policy.local.json < GUARDIAN_JSONL
```

`KIND`는 `collateral`, `oracle`, `withdraw-cap` 중 하나입니다. 운영팀의 독립 서명 키로 요청을 정족수만큼 서명한 뒤 승인 묶음을 가져옵니다. 정책 파일은 전달 수단일 뿐이며, 워커는 파일에 쓰인 값만으로 승인하지 않습니다. 서명은 클러스터·가드·대상·제안 ID·실행 epoch·변경값·만료 슬롯에 묶입니다. 운영자 개인 키는 guardian 서버가 아니라 별도 운영 환경에서 보관하고, 서명된 JSON만 전달하세요. 미승인 제안은 자동 취소됩니다.
각 운영자는 `approval-review`의 값·제안 ID·클러스터 genesis hash를 독립적으로 확인한 뒤 서명해야 합니다. `approval-sign` 자체는 네트워크에 접속하지 않으며, 잘못된 요청에 서명하더라도 워커는 자신의 RPC genesis hash와 다르면 거부합니다.

Solend **로컬넷 fixture**의 최대 유출량 설정은 운영 부담을 줄이는 두 가지 제한 경로도 지원합니다. `GUARDIAN_AUTO_DECREASE_FLOORS="MARKET_STATE_PUBKEY=5"`처럼 시장별 최저 한도를 워커 시작 환경에 지정하면, 체인 상태와 제안의 스냅샷이 일치하고 `최저 한도 ≤ 새 한도 < 현재 한도`일 때만 별도 운영 서명 없이 Ack합니다. 값이 없으면 자동 감소는 꺼집니다. 증가는 운영팀이 한 번 서명한 범위 안에서만 처리할 수 있습니다:

```sh
./guk config envelope-request MIN_CAP MAX_CAP MAX_STEP_BPS USES UNTIL_SLOT .gf-envelope-request.json
./guk config envelope-review .gf-envelope-request.json
./guk config envelope-sign .gf-envelope-request.json OPERATOR_1.json .gf-envelope-one.json
./guk config envelope-sign .gf-envelope-one.json OPERATOR_2.json .gf-envelope-two.json
./guk config envelope-import .gf-envelope-two.json
```

범위는 해당 시장·클러스터·가드, 실행 epoch(최대 8회), 절대 상한, 현재값 대비 1회 최대 증가율, 최대 3,600슬롯의 만료, 온체인 승인 nonce에 묶입니다. 조건 밖의 제안은 기존처럼 취소하며, 오라클·담보·권한 반환은 계속 건별 2-of-3 승인이 필요합니다. 평소 건별 승인은 CLI가 만료를 요청 시점부터 3,600슬롯 이내로 제한합니다. `guk config revoke ID --policy-only`는 관리자 키만으로 온체인 **승인 전용 nonce**를 올리고 현재까지 생성된 제안 ID를 닫아, 옛 서명과 이미 Ack된 제안을 무효화합니다. 복구 nonce·epoch는 건드리지 않습니다. 다른 서명 승인도 다시 받아야 하지만 복구 서명은 그대로 유지됩니다. `guk config revoke ID`는 이에 더해 guardian의 Cancel도 시도합니다. 사고 때 `guk config quarantine-protocol`은 guardian 서명으로 같은 무효화와 임시 보류를 적용합니다. 제안 계정은 pending으로 남더라도 닫힌 ID이면 실행할 수 없습니다. 구버전 불변 가드에는 이 철회 방식을 사용할 수 없고 새 가드 배포가 필요합니다. 자동 감소는 관리자 키 탈취 시 최저 한도까지 내려가는 가용성 공격을 허용하므로, 시장별 하한을 보수적으로 정하거나 설정을 생략해 끕니다. 이 자동화는 실제 Save 프로토콜에 적용됐거나 운영망 검증을 마쳤다는 뜻이 아닙니다.

기존 버전의 서명 없는 항목과 온체인 nonce가 없는 예전 서명 JSON은 새 워커에서 거부됩니다. 업그레이드할 때 이미 끝난 승인은 정책에서 제거하고, 진행 중인 제안은 새 ID·epoch·nonce로 다시 요청·서명해야 합니다. 운영팀 공개키 목록도 정책 파일과 같은 쓰기 권한으로 관리하지 마세요.

설정 가드의 계획된 관리자 교체는 `./guk config rotate-admin NEW_ADMIN.json` 후 확정 상태에서 `./guk config adopt-admin NEW_ADMIN.json`을 실행합니다. 복구 위원 한 명을 교체하려면 `./guk config rotate-council INDEX_1_TO_3 NEW_COUNCIL.json`을 사용합니다. 관리자 키를 잃었으면 독립 guardian·서로 다른 현 복구 위원 2명·새 관리자 서명으로 `./guk config recover-admin-start COUNCIL_A.json COUNCIL_B.json NEW_ADMIN.json DEADLINE_SLOT`을 실행합니다. `recover-admin-status`로 지연 종료 슬롯을 확인한 뒤 `recover-admin-finalize NONCE`, 확정 후 `adopt-admin NEW_ADMIN.json`을 실행합니다. guardian은 지연 중 `recover-admin-veto NONCE`로 거부할 수 있습니다. 복구 시작 즉시 기존 제안은 무효화되고, 복구 기간에는 새 관리자 변경·실행·권한 반환이 온체인에서 차단됩니다. 복구 실행 기간이 지나면 이 차단은 자동으로 풀리지만, 만료된 계획 자체는 실행할 수 없습니다.

워커는 Geyser 이벤트를 받고 RPC 조회로 누락을 대사합니다. 정책에 맞는 제안은 Ack, 그 외 제안은 취소하며 결과를 다시 확인합니다. 권한 반환 요청은 **알림만 보내고 자동 승인하지 않습니다.** LLM 사건 분석도 읽기 전용 보조 기능으로, 온체인 승인 판단을 대신하지 않습니다.

두 RPC를 사용할 때는 소유자만 읽는 0600 JSON 파일에 `listen`, `primary_rpc`, `secondary_rpc`, `expected_genesis`를 넣고 `gf-rpc-failover PRIVATE_CONFIG_JSON`을 별도 실행합니다. 워커 정책의 `rpc_url`은 이 파일의 `listen`에 맞춘 루프백 URL로 설정합니다. 네트워크 오류·HTTP 장애·`node behind` 응답이 나면 다른 공급자로 전환합니다. 공급자는 시작 시와 10초 간격 점검에서 제네시스·건강 상태·확인 슬롯을 검사하며, 일시적인 슬롯 차이는 8슬롯까지 허용합니다. 서명 거래는 바이트를 바꾸지 않고, 응답 유실 때에는 같은 서명의 상태를 조회한 뒤 재전송합니다. 둘 다 실패하거나 뒤처졌으면 실패로 처리합니다. 이 프록시는 **신뢰하는 동일 체인 공급자 사이의 장애 전환**이지 RPC 응답 정족수 검증이나 악성 공급자 방어가 아닙니다. 공개 devnet RPC 두 곳을 통한 시험은 보조 공급자의 HTTP 429 제한으로 통과하지 못했으므로, 이중화 기능을 운영망 검증 완료로 간주하지 않습니다.

Token-2022 수수료 가드의 반환은 별도 `gf-fee` 명령을 사용합니다: `return-propose ADMIN.json RECIPIENT_ADDRESS` → `return-status` → `return-ack GUARDIAN.json NONCE RECIPIENT_ADDRESS UNTIL_SLOT` → 지연 후 `return-execute PAYER.json RECIPIENT.json`. 각 명령 앞에는 `RPC_URL FEE_GUARD_PROGRAM MINT`를 넣습니다. 수령자도 실행 거래에 서명해야 하며, 반환 뒤 해당 가드 인스턴스는 종료됩니다. 다시 연결하려면 **새 가드 프로그램 ID와 새 설정 계정**을 배포해야 합니다. 종료된 옛 PDA에 수수료 권한을 다시 넘기면 안 됩니다.

관리자 분실 복구 전에 `./guk policy approve-fee-recovery POLICY_FILE MINT admin NONCE NEW_ADMIN EXPIRES_SLOT`로 정확한 복구를 등록하고, 워커가 새 정책 revision을 읽은 것을 확인합니다. guardian 복구는 `guardian NONCE NEW_GUARDIAN EXPIRES_SLOT COUNCIL_1 COUNCIL_2 COUNCIL_3`로 새 위원 3명까지 승인값에 고정합니다. 등록되지 않았거나 값이 다른 복구는 워커가 거부합니다. 승인 철회는 `./guk policy revoke-fee-recovery POLICY_FILE MINT admin|guardian NONCE`입니다. 탈취된 기존 관리자는 자기 교체를 거부할 수 없고, guardian만 대기 중 복구를 거부할 수 있습니다.

## .env 설정

`.env.example`을 `.env`로 복사해 Discord 웹훅 URL을 입력하세요. LLM 분석을 쓸 때만 `LLM_API_KEY`도 입력합니다. DeFi 설정 가드를 쓰면 독립 운영팀의 공개키 목록 `GUARDIAN_OPERATOR_PUBKEYS`와 정족수 `GUARDIAN_OPERATOR_THRESHOLD`를 설정해야 워커가 시작합니다. 예를 들어 3명 중 2명 승인에는 공개키 3개와 threshold `2`를 사용합니다. `chmod 600 .env` 후 실행할 셸에서 `source .env`를 사용하세요. `.env`는 Git에서 제외됩니다.

감시 파이프라인에 `--case-db CASES.sqlite --llm-discord`를 추가하면 초기 Discord 알림 뒤 확정된 사건만 LLM으로 분석해 후속 알림을 자동 전송합니다. LLM은 방어 실행에 관여하지 않습니다.

워커 정책 파일과 guardian 키 파일도 소유자가 현재 사용자이고 권한이 `0600` 이하인 일반 파일이어야 합니다. 파일 자체가 심볼릭 링크면 거부합니다.

## 지원 범위

임의의 DeFi 프로토콜에 자동으로 붙는 범용 어댑터는 아닙니다. Save/Solend 호환 설정 코드는 현재 로컬넷 fixture 범위이며, 설정 가드의 Squads vault 반환 CLI는 지원하지 않습니다. 수수료 가드의 권한 반환은 로컬넷에서 검증했지만 운영망 장애·독립 키 보관·외부 프로토콜 연결 검증을 대체하지 않습니다. 독립 guardian이 정직하게 운영된다는 전제도 필요합니다. 실제 프로토콜에 적용하기 전에는 해당 ABI·권한·업그레이드 경로를 별도로 검토해야 합니다.

설정 가드 계정 형식은 관리자 복구 차단 상태를 위해 334바이트에서 342바이트로 바뀌었습니다. 기존 334바이트 계정이 있는 배포의 프로그램을 **제자리 업그레이드하면 안 됩니다.** 해당 배포는 별도 마이그레이션과 권한 반환 계획을 검토해야 합니다.
