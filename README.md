# Guardian Kit

솔라나 프로토콜의 위험한 운영 변경을 **즉시 실행하지 못하게 지연**하고, 독립 guardian이 그 사이 승인하거나 거부할 수 있게 하는 도구입니다. 감시 워커는 제안과 체인 상태를 확인해 정책에 맞는 변경만 승인하고, 미승인 변경은 취소합니다. 워커가 중단돼도 온체인 Ack가 없으면 보호 대상 변경은 실행되지 않습니다.

현재 보호 대상은 loader-v3 프로그램 업그레이드, 검토된 ABI의 DeFi 운영 설정, Token-2022 전송 수수료 설정입니다. 보호하려는 권한이 실제로 Guardian Kit 가드를 거쳐야 효과가 있습니다.

## 실행과 시연

저장소 루트에서 실행합니다. `./guk`는 이 저장소의 CLI 실행 스크립트이며, 전역 설치 명령이 아닙니다. 전체 로컬넷 시연 빌드는 macOS, Agave/Solana CLI·SBF 도구 2.1.21, Rust/Cargo, Python 3가 필요합니다.

```sh
bash scripts/build-submission.sh --check
bash scripts/build-submission.sh
python3 scripts/run-submission-demo.py
```

시연은 임시 validator와 일회용 키를 사용합니다. 실서비스 자금을 사용하지 않습니다. 권한 위임·반환만 빠르게 확인하려면 `bash scripts/harden-timelock-localnet.sh`, 참조 DeFi 설정 경로는 `RETURN_TEST=1 bash scripts/verify-config-guard-localnet.sh`를 실행할 수 있습니다.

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
./guk config allow-next KIND VALUE UNTIL_SLOT
./guk config propose KIND VALUE
./guk config ack ID UNTIL_SLOT    # 또는 ./guk config veto ID
./guk config execute ID

worker/target/debug/guardian-feed-worker worker/policy.local.json < GUARDIAN_JSONL
```

`KIND`는 `collateral`, `oracle`, `withdraw-cap` 중 하나입니다. 워커 정책을 쓰는 경우 `allow-next`로 해당 변경을 허용한 뒤 제안·Ack·실행 순서로 진행합니다.

워커는 Geyser 이벤트를 받고 RPC 조회로 누락을 대사합니다. 정책에 맞는 제안은 Ack, 그 외 제안은 취소하며 결과를 다시 확인합니다. 권한 반환 요청은 **알림만 보내고 자동 승인하지 않습니다.** LLM 사건 분석도 읽기 전용 보조 기능으로, 온체인 승인 판단을 대신하지 않습니다.

## .env 설정

`.env.example`을 `.env`로 복사해 Discord 웹훅 URL을 입력하세요. LLM 분석을 쓸 때만 `LLM_API_KEY`도 입력합니다. `chmod 600 .env` 후 실행할 셸에서 `source .env`를 사용하세요. `.env`는 Git에서 제외됩니다.

## 지원 범위

임의의 DeFi 프로토콜에 자동으로 붙는 범용 어댑터는 아닙니다. Save/Solend 호환 설정 코드는 현재 로컬넷 fixture 범위이며, 설정 가드의 Squads vault 반환 CLI는 지원하지 않습니다. **Token-2022 수수료 가드에는 아직 권한 반환 경로가 없으므로 장기 운영 mint에 연결하면 안 됩니다.** 독립 guardian이 정직하게 운영된다는 전제도 필요합니다. 실제 프로토콜에 적용하기 전에는 해당 ABI·권한·업그레이드 경로를 별도로 검토해야 합니다.
