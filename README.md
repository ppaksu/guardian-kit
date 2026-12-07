# Guardian Kit

솔라나 프로토콜의 위험한 운영 변경을 온체인에서 지연시키고, 독립 guardian이 실행 전에 승인하거나 거부할 수 있게 하는 도구입니다. 감시 워커는 제안과 체인 상태를 확인해 정책에 맞지 않는 변경을 취소합니다. 보호하려는 권한이 실제로 가드를 거쳐야 효과가 있습니다.

현재 구현은 loader-v3 프로그램 업그레이드, 검토된 ABI의 DeFi 운영 설정, Token-2022 전송 수수료 설정을 다룹니다. 임의의 DeFi 프로토콜에 자동으로 붙는 범용 어댑터는 아닙니다.

## 빌드

Rust/Cargo와 Agave/Solana CLI·SBF 도구 2.1.21이 필요합니다. Geyser 플러그인은 validator와 호환되는 Rust 1.81.0으로 빌드합니다.

```sh
cargo build --manifest-path worker/Cargo.toml --locked --bins
cargo build --release -p guardian-feed-receiver
CARGO_TARGET_DIR=target/rust181 cargo +1.81.0 build --release -p guardian-feed-plugin
cargo build-sbf --arch sbfv1 --manifest-path programs/gf-timelock/Cargo.toml
cargo build-sbf --arch sbfv1 --manifest-path programs/gf-fee-guard/Cargo.toml
cargo build-sbf --arch sbfv1 --manifest-path programs/gf-config-guard/Cargo.toml
```

`programs/gf-defi-demo`는 DeFi 설정 가드의 참조 대상입니다. 실서비스 대상에 그대로 연결할 수 있다는 뜻은 아닙니다.

## CLI

`./guk`은 저장소 안에서 실행하는 명령입니다. 전역 설치 명령이 아닙니다. 전체 명령은 `./guk help`와 `./guk config help`에서 확인합니다.

```sh
./guk setup RPC_URL GUARD_PROGRAM TARGET_PROGRAM --payer PAYER.json --guardian GUARDIAN.json --upgrade-authority CURRENT_AUTHORITY.json
./guk connect inspect
./guk connect plan worker/policy.local.json DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3
./guk onboard worker/policy.local.json DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3 --apply
./guk connect verify worker/policy.local.json --expect DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3
```

`inspect`와 `plan`은 읽기 전용입니다. `onboard --apply`는 현재 권한자의 서명으로 업그레이드 권한을 가드 PDA에 넘깁니다. 실제 자산을 관리하는 프로토콜에 적용하기 전에는 대상의 ABI·권한·업그레이드 경로와 배포된 가드 코드를 별도로 검토해야 합니다.

Squads v4 vault가 현재 권한자라면 `./guk connect inspect --squads MULTISIG VAULT_INDEX`와 `./guk connect propose-squads ... --squads MULTISIG VAULT_INDEX`를 사용합니다. Squads의 기존 승인·실행 절차를 건너뛰지 않습니다.

설정 파일 `.gf.local.json`, `.gf-config.local.json`과 키 파일은 Git에 올리지 마세요. 저장소는 소스만 담고, 로컬넷 시연·측정 산출물은 포함하지 않습니다.
