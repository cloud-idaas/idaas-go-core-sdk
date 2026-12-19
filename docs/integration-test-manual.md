# 集成测试手册

环境准备和安全输出命令见[集成测试入口](../integration/README.md)。
本文列出用例、开关及进阶操作，所有真实认证均使用专用测试实例、应用和凭据。

## 术语与操作约定

| 名词 | 在本文中的含义 |
| --- | --- |
| Provider／取票 | Provider 是凭证提供者；取票指调用 SDK 获取凭证，结果可能来自仍有效的缓存，不一定产生网络请求 |
| 预取／自然刷新／硬过期 | 预取在到期前刷新；自然刷新等待 SDK 按真实时钟触发，不手工强制失效；硬过期是令牌绝对截止时间，SDK 不再交付旧令牌 |
| `Invalidate` | 主动使缓存失效以触发后续重新获取；不能用它替代自然刷新验收 |
| 协调器／控制目录 | 协调器是测试外部负责修改专用密钥、信任或集群状态的管理程序或操作者；控制目录用于交换准备完成信号，并不是 SDK 自动管理的业务目录 |
| `*.ready`／`*.checked` | 阶段确认文件；只在对应外部操作完成并回读核实后创建，不能预先批量创建来绕过等待 |
| JWT／JWKS／kid | 本文的 JWT（JSON Web Token）是签名令牌；JWKS（JSON Web Key Set）是验签公钥集合；kid（Key ID）是令牌头中选择公钥的标识，不能仅凭解码结果判断签名有效 |
| issuer／audience／subject | 外部 JWT 的签发者、接收方和主体身份；必须与联邦信任匹配。这里的外部 issuer 不一定是 SDK 顶层配置中的 IDaaS `issuer` |
| SA／TokenRequest／TokenReview | SA 是 Kubernetes ServiceAccount；TokenRequest 签发其令牌，TokenReview 由集群检查令牌是否有效；IDaaS 静态 JWKS 验签不等同于 TokenReview |

STRICT／LENIENT、退避和调用方取消的含义见[缓存与生命周期说明](core-parity-migration.md#token-results-and-refresh)。
开关值 `on` 表示显式启用该场景；路径变量指向你准备的文件或目录，不能直接使用示例占位值。
涉及协调器的用例需同时准备测试进程和管理操作；在专用测试环境中执行，结束后恢复外部状态。
协调器通过下文指定的控制文件推进阶段，不依赖测试日志；状态过滤器会丢弃 `t.Log` 正文。
每轮使用全新的私有控制目录，不能复用上次的确认文件。

## 运行单个用例

从仓库根目录定义状态输出函数。参数依次为用例正则、超时和构建标签：

```bash
set -o pipefail
run_case() {
  go test -count=1 -json -tags="${3:-integration}" \
    -run "$1" -timeout "${2:-5m}" ./integration 2>&1 |
    go run ./scripts/sdk-check test-summary
}
run_case '^TestClientSecretPost$'
```

函数第二、三参数可省略，分别默认为 `5m` 和 `integration`；
例如 `run_case '^TestLiveTokenRotationAcrossExpiry$' '16m'` 用于需要较长等待的场景，
`run_case '^TestLiveKubernetesSigningKeyRotation$' '13m' 'integration,localk8s'` 同时启用 Kubernetes 标签。
运行前仍需完成各小节的配置和开关。`-run` 是测试名称的正则匹配，`^...$` 表示只选择该名称。

仅保留状态输出。`.local/credentials.env`、令牌文件和控制目录不进入 Git 或报告。
不要对真实令牌文件执行放宽权限的操作；权限负面用例应使用独立测试文件。

## 基础用例

配置位于 `integration/testdata/.local/`；同名 `*.example.json` 是模板。

| 用例 | 配置名（省略 `.json`） | 前置条件 |
| --- | --- | --- |
| `TestClientSecretBasic` / `TestClientSecretPost` / `TestClientSecretJwt` | `client_secret_basic` / `client_secret_post` / `client_secret_jwt` | `IDAAS_CLIENT_SECRET` |
| `TestPrivateKeyJwt` | `private_key_jwt` | `IDAAS_PRIVATE_KEY`，RSA PEM 或文件路径 |
| `TestPCA` | `pca` | 配对私钥、叶子证书和 1–5 张中间 CA 证书 |
| `TestPkcs7` | `pkcs7` | 阿里云 ECS、IMDSv2 |
| `TestPkcs7AwsEc2` | `pkcs7_aws_ec2` | AWS EC2、IMDSv2、RSA-2048 信任 |
| `TestOidc` | `oidc_computer` | `OIDC_TOKEN_FILE_PATH` 或配置的文件来源 |
| `TestOidcKubernetes` | `oidc_kubernetes` | Pod 的 SA Token 或显式文件 |
| `TestOidcAzureVm` | `oidc_azure_vm` | 已绑定 Managed Identity 的 Azure VM |
| `TestOidcGoogleVm` | `oidc_google_vm` | GCE VM 和可用 Service Account |
| `TestPluginAuthn` | `client_secret_basic` | 测试进程注册回声插件，复用 Basic 链路 |
| `TestAllAuthnMethods` | 上述配置 | 批量认证，不含插件；`-m all` 脚本另跑插件 |
| `TestCachedCredentialIsReused` / `TestFactoryPublicApiFlow` | `client_secret_basic` | 缓存复用及工厂生命周期 |
| `TestTokenExchange` | `client_secret_post` | 实例启用 token-exchange；可用 `IDAAS_SUBJECT_TOKEN`、`IDAAS_SUBJECT_TOKEN_TYPE`、`IDAAS_EXCHANGE_SCOPE` 覆盖 subject、类型和交换 scope |
| `TestWrongClientSecretInvalidClient` | `client_secret_basic` | EIAM Basic 负面路径，预期 HTTP 400 / `invalid_client_credential` |
| `TestRefreshTokenRenewal` | `client_secret_basic` | `IDAAS_REFRESH_TOKEN`；使用可续期的用户授权令牌 |
| `TestLiveConcurrentPublicFactoryAndUA` | `client_secret_basic` | 16 个公开入口并发取票及 SDK 交付给传输的 User-Agent |
| `TestFileOidcPermissionCheck_RealTokenFile` | `oidc_computer` | 检查权限告警；当前 Beta 为 warn-only |
| `TestOpenBrowser_RealSubprocess_NoUserCodeLeak` | 无 | `IDAAS_IT_BROWSER=on`，可能打开真实浏览器 |
| `TestHumanFederatedDeviceFlow_RealIdP` | `human_federated` | `IDAAS_IT_HUMAN_FLOW=on`，需人工授权 |

常用补充入口：

| 测试正则 | 内容 |
| --- | --- |
| `^TestFactoryOtherApis$` | 工厂查询 API |
| `TestGetCredentialWithContext` / `TestGetCredentialWithDeadline` | context 取消与超时 |
| `TestTokenListener` | 生命周期事件 |
| `^TestStaleValueBehaviorConfig$` | 缓存策略配置 |

认证用例检查 Access Token、Bearer 类型、有效期和配置请求的权限。
JWT `alg/kid` 的解码结果不代表签名已验证。
多 scope 隔离另需 `IDAAS_SECOND_SCOPE`：同一应用已授权且不同于默认值的完整 scope。

## 缓存与凭据来源

默认复用 `client_secret_basic.json`。

| 用例 | 开关／配置 | 验证内容 |
| --- | --- | --- |
| `TestLiveCacheFailurePolicies` | Basic 配置 | 真实 4xx 拒绝下的 STRICT/LENIENT 和过期前冷却，硬过期后用本地 503 验证抢救和再次冷却 |
| `TestLiveCacheRecoveryAfterRejection` | Basic 配置 | 同一 Provider 在真实拒绝后自然等待首档冷却，再验证新票和恢复请求次数 |
| `TestLiveRefreshWaitTimeoutAndCancellation`、`TestLiveConcurrentRefreshWithCanceledWaiters` | Basic 配置 | 共享等待及调用方取消 |
| `TestLiveFactoryInitializationAndScopeRecovery` | 另需 `IDAAS_SECOND_SCOPE` | 初始化／新 scope 获取失败后的重试 |
| `TestLiveTokenRotationAcrossExpiry` | `IDAAS_IT_CACHE_ROTATION=on` | 自然时间刷新及跨初始到期点交付 |
| `TestLiveNaturalFailureAcrossExpiry` | `IDAAS_IT_NATURAL_FAILURE=STRICT` 或 `LENIENT` | 真实拒绝、自然硬过期、退避及恢复；两种模式分进程运行，超时 `30m` |
| `TestLiveFailureBackoffErrorMetadata` | `IDAAS_IT_FAILURE_DIAGNOSTIC=on` | 固定分类诊断，使用加速时钟 |

加速缓存期限钟只用于进入刷新或过期窗口，失败冷却使用独立单调时钟。
本地冷却基准依次为 1、2、4、8、10 秒，另加 0–20% 正抖动。首次硬过期只重置本地限制及计数。
`TestLiveCacheFailurePolicies` 在有效限流 `Retry-After` 未结束时验证无请求，否则只触发一次本地抢救，失败后立即重读不得再次请求。两种模式都不能拿到过期值。
恢复用例自然等待首档 1–1.2 秒本地冷却，轮询上限为 10 秒（不含上游请求耗时），
期间只接受退避错误，不通过 Invalidate 或重建 Provider 绕过冷却。

ECS 自然刷新另设 `IDAAS_IT_ROTATION_SOURCE=ecs`、`IDAAS_IT_ECS=on`，
使用专用 `pkcs7.json`；未设置 source 时使用 Basic。
`TestLiveTokenRotationAcrossExpiry` 要求真实重新认证，不以手工 Invalidate 替代自然刷新。

### 自定义 OIDC

`TestLiveCustomOIDCSourceAndRejections`、`TestLiveOIDCFileReplacement`、
`TestLiveOIDCExplicitKubernetesFile` 需要：

- `IDAAS_IT_CUSTOM_OIDC=on` 和 `.local/oidc_live.json`。
- 专用静态 JWKS 信任；`IDAAS_IT_OIDC_SIGNING_KEY` 指向仓库外权限 `0600` 的签名私钥。
- `IDAAS_IT_OIDC_ISSUER`、`IDAAS_IT_OIDC_AUDIENCE`、`IDAAS_IT_OIDC_SUBJECT`；
  subject 同时用作测试 JWKS 的 kid。
- 配置中的 Token 文件必须专供测试，文件替换用例会改写它。

用例检查合法签名及过期、错误 audience/subject、篡改签名的拒绝。
显式 Kubernetes 文件来源测试不等于真实集群 SA Token 验收。

### RSA 私钥轮换

`TestLiveRSAKeyFileRotation` 需 `IDAAS_IT_RSA_ROTATION=on`、`private_key_jwt.json`
和全新的 `IDAAS_ROTATION_CONTROL_DIR`（权限 `0700`）。先将旧测试私钥放入
`active-rsa.key.pem`（`0600`），并让配置指定的私钥环境变量指向该文件。
测试进程与管理协调器按以下顺序握手，协调器仅操作专用测试公钥：

1. 启动测试，等待测试写出 `initial.ready`，确认旧钥已完成初始认证。
2. 协调器登记新公钥、禁用旧钥，回读确认后写入 `disabled.ready`（`0600`）。
3. 测试重新使用旧钥认证并检查拒绝结果，再写出 `old-checked.ready`。
4. 协调器收到该信号后，原子替换 `active-rsa.key.pem` 为新钥，写入 `swapped.ready`（`0600`）。
5. 测试验证同一 Provider 使用新钥认证和缓存成功后写出 `complete.ready`。
   协调器等待测试结束并记录结果，在 finally 中恢复原测试钥状态；失败或超时也必须恢复。

旧钥仍被接受时保留 FAIL，不能用新钥认证成功覆盖。
`TestLiveRSAKeyDisablePropagation` 使用 `IDAAS_IT_RSA_PROPAGATION=on` 和同一协议，
每 5 秒观察一次，最多 8 分钟；传播时延不替代“立即拒绝”断言。

## HUMAN 授权与刷新

`TestLiveHumanDeviceAuthorizationAndRefresh` 需 `IDAAS_IT_LIVE_HUMAN=on` 和
`IDAAS_IT_HUMAN_CONTROL_DIR`。控制目录每轮新建，位于仓库外、权限 `0700`；
其中提示和缓存文件使用 `0600`。

复用 Basic 配置的实例、应用和端点，但不使用客户端密钥。
应用须允许公开客户端并启用 device_code、refresh_token；默认 scope 为 `openid offline_access`。
URI／短码通过 `interactive-prompt.json` 交给宿主安全展示，SDK 不自动打开浏览器。
服务端不签发 Refresh Token 时，刷新子用例跳过，不计为刷新成功。

- `IDAAS_IT_HUMAN_NATURAL=on`：自然等待初始 Access Token 到期，验证提前续期、磁盘更新及新 Provider 复用。
  要求初始剩余有效期 1–10 分钟，使用 `12m` 超时。
- `TestLiveHumanInvalidGrantFallback`：另设 `IDAAS_IT_EXPECT_INVALID_GRANT_FALLBACK=on`
  和 `IDAAS_IT_HUMAN_REPLAY_SOURCE`。源文件须为权限 `0600`、身份和端点匹配、Access Token
  已自然过期的历史缓存。先确认旧 Refresh Token 真实返回 HTTP 400 / `invalid_grant`，
  再复制原字节到新控制目录；不改原文件。随机非法字符串不能替代这一前置条件。

## 信任材料与 PCA

`TestLiveTrustRotationAndRetirement` 需 `IDAAS_IT_TRUST_ROTATION=on`，
`IDAAS_IT_TRUST_CONTROL_DIR` 指向仓库外 `0700` 目录，包含 STRICT 配置
`config-a.json`、`config-b.json`；私钥通过各配置的环境变量提供文件路径。

协调器只修改新建的专用信任源：A → A+B → B。每轮使用全新控制目录，按以下顺序操作：

| 阶段 | 测试进程 | 管理协调器 |
| --- | --- | --- |
| 初始 A | A 认证成功后写 `initial.ready` | 等待该文件后，加入 B 并保留 A；回读确认后写 `overlap.ready` |
| 重叠 A+B | 使用 B 初始化并确认 A 仍能认证，写 `new.ready` | 等待该文件后才移除 A；回读确认后写 `retired.ready` |
| 仅 B | 检查 A 的 OAuth 拒绝及同一 B Provider 的自然刷新 | 等待测试结束，记录结果并在 finally 中恢复专用信任源 |

所有阶段文件使用 `0600`。B 初始凭证剩余有效期须为 1–10 分钟，以覆盖完整自然刷新；
外层测试使用 `16m` 超时。不能提前创建 `overlap.ready` 或 `retired.ready` 跳过对应屏障。
PCA 叶子证书配置变更需要 Reset／重新初始化，不支持据此推断证书热加载或 CRL／OCSP。
CRL（证书吊销列表）和 OCSP（在线证书状态协议）用于查询证书吊销状态，不包含在此轮换用例的验证范围内。
`TestLiveTrustRotationDiagnostics` 另需 `IDAAS_IT_TRUST_DIAGNOSTIC=on`，仅作诊断。

`TestLivePCARequiredChainAndClientUsage` 需 `IDAAS_IT_PCA_PROFILE=on`、
`IDAAS_IT_PCA_PROFILE_DIR`。目录中的 `0600` `profiles.json` 映射
`positive`、`no-intermediate`、`no-client-auth-usage` 到各自 `configFile`／`keyFile`。
正向材料须有根 CA、中间 CA、叶子证书及配对私钥；负向材料分别只移除中间 CA 或 ClientAuth EKU，
预期 HTTP 400 / `invalid_client_x509_chain` 或 `invalid_client_x509`。
叶子证书代表应用，中间 CA 将其连接到受信任根 CA；ClientAuth EKU 是证书中声明允许客户端认证的扩展用途。

## Kubernetes 专项

这些用例需要 `integration,localk8s` 标签和专用隔离集群。每轮使用全新控制目录（`0700`），
配置、JWT、kubeconfig 和确认文件 `0600`；不得使用业务集群签名钥或公开 API Server。

### 绑定对象删除

`TestLiveKubernetesBoundObjectRevocationBoundary` 需 `IDAAS_IT_K8S_REVOCATION=on`、
`IDAAS_IT_K8S_REVOCATION_DIR`，包含 `pod.json`、`service-account.json` 两份 STRICT 配置。

协调器创建独立 namespace、SA 和未调度绑定 Pod，用 TokenRequest 签发 600 秒 JWT。
先确认 TokenReview 和 IDaaS 均接受，再分别删除绑定 Pod／SA。
TokenReview 拒绝后写入 `pod.review-rejected`／`service-account.review-rejected`。

SDK 保持同一 Provider，Invalidate 后使用同一未过期 JWT 重新认证。
当前静态 JWKS 信任仍可能接受它；这不代表支持 Kubernetes 绑定对象的即时撤销。

### 实际签名钥轮换

`TestLiveKubernetesSigningKeyRotation` 需 `IDAAS_IT_K8S_KEY_ROTATION=on`、
`IDAAS_IT_K8S_KEY_ROTATION_DIR`，超时 `13m`。

控制目录包含：

- `client.json`：STRICT Kubernetes OIDC 配置，真实 HTTPS IDaaS、专用联邦凭证，来源为 `active.jwt`。
- `source-proof.json`：预期 `issuer`、`audience`、`subject`。
- `key-a.pub.pem`、`key-b.pub.pem`：独立验签公钥；私钥仅交给专用 API Server。
- `a.jwt`：初始由 A 签名的 TokenRequest 令牌。
- `b.jwt`、`b-fresh.jwt`：在下述对应阶段签发并写入；与 A 使用同一集群、SA、issuer 和 audience，
  但 kid 不同，后两者均由 B 签名。

协调器按以下阶段操作：

1. 等待测试写出 `initial.ready`，确认 A 已认证并命中缓存，再将集群验证钥改为 A+B、签名钥切为 B。
   签发并写入 `b.jwt`，核对 JWKS kid 和 TokenReview；专用 IDaaS 静态 JWKS 更新为 A+B，
   回读并独立确认两者可认证后写 `overlap.ready`。
2. 等待测试写出 `new.ready`，确认同一 Provider 已使用 B 认证，再从集群和 IDaaS 信任中移除 A。
   TokenReview 拒绝未过期 A、接受 B，再签发 `b-fresh.jwt`。
   确认 A 返回 HTTP 400 / `invalid_client_assertion`、B 成功后写 `retired.ready`。
3. 同一 Provider 检查换钥、旧 A 拒绝、恢复 B、缓存及自然刷新跨过期。
   恢复后的 B 凭证剩余有效期须为 1–6 分钟，才能在用例预算内完成自然刷新验证。

API Server 必须使用独立数据目录、端口和回环监听。
启动前检查路径，备份默认 k3s 管理配置及链接；每次重启后恢复原入口，
通过显式 kubeconfig 检查两个控制面，结束后核对原集群健康并停止专用控制面。
此用例使用管理更新的静态 JWKS；动态获取验证见下一节。

## 动态 JWKS

`TestLiveDynamicJWKSOIDCAuthentication` 需 `IDAAS_IT_DYNAMIC_JWKS=on`，
`IDAAS_IT_DYNAMIC_JWKS_DIR` 包含 `uri.json`、`issuer.json` 两份独立 STRICT 配置。

协调器登记专用 `dynamic_from_jwks_uri`／`dynamic_from_issuer` 信任，回读模式和公开签名钥，
提供新鲜且签名、issuer/audience/subject 均符合配置的 JWT 文件。
用例检查取票、缓存和篡改签名后的 `invalid_client_assertion`。
创建信任时无法取得 JWKS 属管理／网络失败，不记为 SDK 测试通过，也不关闭 TLS。

`TestLiveDynamicJWKSUnknownKeyRecovery` 需 `IDAAS_IT_DYNAMIC_RECOVERY=on`，
`IDAAS_IT_DYNAMIC_RECOVERY_DIR` 指向本轮新建的 `0700` 控制目录，
包含 `uri.json`、`issuer.json`、`unknown.jwt`、`recovery.jwt`（均为 `0600`）。
负向 JWT 必须用不在信任 JWKS 中的钥签发，而非只改合法签名字段。

每种模式在同一 Provider 上检查初始认证、两次 HTTP 400 / `invalid_client_assertion`、
恢复合法来源后的认证及缓存。每次拒绝后测试写出
`<mode>-<first|cooldown>.rejected.ready`（`mode` 为 `uri` 或 `issuer`），
协调器等待该文件后只读核对 `JwksLastObtainedTime`，再写对应的
`<mode>-<first|cooldown>.checked`（`0600`），测试才继续下一次请求。
例如收到 `uri-first.rejected.ready` 后完成回读，再创建 `uri-first.checked`；不要提前创建确认文件。
首次未知 kid 后时间应增加，紧接的第二次不变。各语言复测需协调同一专用信任源的使用时间。
此用例不覆盖完整冷却时长或 JWKS 网络失败恢复。

## 本地协议与系统测试

本地测试使用合成凭据，其结果与真实云验收分别记录。

| 入口 | 条件／范围 |
| --- | --- |
| `TestLocalProtocol` 前缀 | `IDAAS_IT_LOCAL_PROTOCOL=on`；回环 HTTP、文件、自然时钟下的刷新、设备轮询、失败策略和文件权限 |
| `TestLocalFactoryLifecycleResourceSoak` | `IDAAS_IT_SOAK_SECONDS=30..28800`；100 次 Init/Reset 后 16 个并发读取者；例如 600 秒配 `13m` 超时 |
| `TestLoopbackHTTPSProxyCredentialIsolation` | `http` 包；回环 CONNECT 代理及测试 CA，不代表企业代理验收 |
| `TestOpenBrowserRealChildIsReapedWithoutLoggingCode` | `util` 包；受控子进程，不打开桌面浏览器 |
| `TestLiveDesktopBrowserLaunch` | `IDAAS_IT_DESKTOP_BROWSER=on`；真实 opener 启动／回收，不确认页面渲染或 MFA |
| `TestLiveDNSFailureAndPublicEndpointRecovery` | `IDAAS_IT_REAL_DNS=on`；不发凭据，检查 NXDOMAIN 分类及公开 JWKS HTTPS 恢复 |

ECS `live_ecs_test.go` 检查真实认证；`live_ecs_metadata_test.go` 只检查元数据格式，
`live_ecs_diagnostic_test.go` 只作分类诊断。后两者不替代真实 Token 认证。
本地 Kubernetes 环境、权限限制和清理步骤见[实验指南](../integration/local-kubernetes/README.md)。
