# 路由规则

供 Loon 与 mihomo 使用的通用规则（AI、高流量、GitHub、Google）。Claude/Anthropic 与 Cursor 均已并入综合 AI（AI服务）；核定的 AI 下载主机归入 HighTraffic。这里不保存客户端配置、订阅地址、节点或凭据。

| 文件 | 来源与用途 |
| --- | --- |
| `rules/AI-Meta.list` | MetaCubeX 综合 AI，并入 Anthropic/Claude（桌面域名、API 入口 IP 及兼容域名）与 Cursor（含官方登录域名；下载主机在 HighTraffic） |
| `rules/AI-Kelee.list` | 可莉 AI 中未被 AI-Meta 覆盖的域名和兼容逻辑 |
| `rules/HighTraffic.list` | 高流量：MetaCubeX YouTube、Twitch、TikTok，加上 GitHub 下载/存储、Google Drive/Photos 文件内容域名与核定的 AI 下载主机（见[下文](#high-traffic)） |
| `rules/GitHub.list` | MetaCubeX GitHub，去掉已进入高流量的下载域名和已在 AI-Meta 中的 Copilot 域名 |
| `rules/Google.list` | MetaCubeX Google（含 Google Play），去掉 YouTube、Drive/Photos 文件内容域名和已在 AI 产物中的域名 |

客户端依次匹配 HighTraffic（及 Telegram）、AI-Meta、AI-Kelee、GitHub、Google，再匹配其他网站规则与直连兜底。mihomo 使用 `behavior: classical`、`format: text`；Loon 使用远程规则。规则中没有策略名称，由各客户端配置指定：HighTraffic、GitHub、Google 绑定 `dmit优先`（fallback：dmit → 腾讯云），AI-Meta / AI-Kelee 绑定 AI服务。

五份产物互不重复，同一条规则只出现在一个产物中。AI 永远优先：高流量排在 AI 之前匹配，所以与 AI 重叠的条目只保留在 AI 产物中；若某条高流量后缀会抢先匹配 AI 域名（例如 AI 新增了 `xxx.youtube.com`），生成器自动去掉这条高流量规则并记录警告，相应流量顺延到后面的列表，不再中止更新。唯一例外是核定的 AI 下载主机（Hugging Face、Cursor、Claude、ChatGPT / Codex、Windsurf、Kiro、LM Studio 的精确下载主机，清单与理由见[下文](#ai-download-hosts)）：它们只提供模型文件、安装包和更新包，从 AI 产物移到 HighTraffic；同厂商的网站、登录和 API 仍在 AI。其余重复按匹配顺序处理：AI-Kelee 去掉 AI-Meta 已有的，GitHub 去掉 AI 与高流量已有的，Google 去掉前面所有列表已有的。

Grok / xAI、Claude / Anthropic 与 Cursor 均走综合 AI 产物（AI-Meta / AI-Kelee → AI服务，下载主机除外），不再单独发布 `Cursor.list`。Cursor 内终端、GitHub 和第三方 API 请求仍按各自目标域名分类。

## 更新

GitHub Actions 每天北京时间 10:30 取源并校验，也可手动运行。MetaCubeX 的八个输入固定到同一提交。五份产物各自独立生成，一个列表出问题不会阻止其他列表更新。内容未变时不产生提交。

出错时的处理方式：

| 情况 | 处理 |
| --- | --- |
| 源中某条规则是不支持的类型、未审查的正则、未审查的 IP / ASN 或未知单段后缀 | 只跳过这一条并记录警告，列表照常发布 |
| 上游混入共享域名（如整个 `github.com`、`googleapis.com`、`cloudfront.net`、Datadog 等遥测平台） | 只去掉这一条并记录警告 |
| AI 与高流量冲突 | AI 优先（[AI 下载主机](#ai-download-hosts)除外），自动去掉或收窄高流量中的冲突条目并记录警告 |
| 某个源下载失败、为空、大量行无法解析（超过 20% 且多于 5 行，例如拿到了校验页）、关键域名缺失，或去重后规则数过少（HighTraffic 不计 AI 下载主机） | 该列表沿用上次发布的版本，其他列表照常更新发布；运行最终标记为失败 |
| 某列表没有可沿用的旧版本 | 该列表不发布，其他列表照常发布；运行最终标记为失败 |
| 代码层面的意外错误（去重不变量被破坏等） | 不写入任何文件，运行失败 |

沿用的旧列表也会参与跨列表去重：如果其中某条规则已归入优先级更高的列表，会从旧列表中删除，并在文件头注明“沿用上次版本”。各列表依赖的源：AI-Meta ← MetaCubeX AI、Anthropic、Cursor；AI-Kelee ← 可莉；HighTraffic ← YouTube、Twitch、TikTok、GitHub（存储域名）；GitHub ← GitHub；Google ← Google。MetaCubeX 提交号获取失败时，所有 MetaCubeX 列表沿用旧版本。

生成器退出码：`0` 全部成功；`2` 部分列表沿用旧版本（其余已写入）；`1` 未写入任何文件。工作流在退出码为 0 或 2 时都会提交已写入的列表，退出码为 2 时最后一步把运行标记为失败。所有警告和失败原因都以 Actions 注释输出，并写入运行页面的 Job Summary（列出每个列表的状态和规则数）。

可莉的 Loon 规则入口使用 Loon `User-Agent`。CI 还通过固定版本 `curl_cffi` 使用 Safari iOS 的 TLS 参数，以处理普通 Linux curl 遇到的浏览器校验；只对可莉入口启用。HTTP 错误或校验页会让 AI-Kelee 沿用上次版本。

```sh
python3 -m unittest discover -s scripts -p 'test_ai_rules.py' -v
python3 scripts/update_ai_rules.py
```

需要与 CI 相同的请求方式时，安装 `curl_cffi==0.16.3` 并添加 `--browser-tls`；常规本机运行仍只依赖 Python 标准库和 curl。

MetaCubeX Google 中的两条 Google Play 下载正则已被已发布的 `xn--ngstr-lra8j.com`、`googlevideo.com` 后缀覆盖，生成时省略；其他新正则跳过并记录警告，需人工审查后再加入。单段后缀（如 `youtube`、`google`）只接受已审查的 Google 品牌顶级域名。

当前唯一的 Azure 域名正则转换为限定关键词与 `webpubsub.azure.com` 后缀的 `AND` 规则，与可莉的 Loon 兼容写法一致；不承诺对任意正则做无损转换。其他新语法会被跳过并出现在警告中，须先人工审查并增加测试才会发布。

官方入口 IP 来自 [Anthropic IP 文档](https://platform.claude.com/docs/en/api/ip-addresses)，桌面补充来自 [网络要求](https://code.claude.com/docs/en/desktop#network-access-requirements)。第三方网关按其域名分类，无法据此识别一次请求具体使用哪个模型。

<a id="claude-compatibility"></a>

## Claude 兼容域名（并入 AI-Meta）

AI-Meta 另外精确匹配 `anthropic.auth0.com`、`anthropic-com.ghost.io`、`anthropic.com.cdn.cloudflare.net`，并匹配 `sentry.io`、`statsigapi.net` 及其子域名。这些兼容域名仍留在 AI-Meta、走 AI服务，不随下载主机移到 HighTraffic；后两项是共享服务，其他应用访问这些域名时也会使用 AI服务 策略。

这些补充由独立生成器保留，不通过规则同步 App 管理。Auth0、Ghost、Cloudflare 的其他域名，以及 Datadog、Sift、Intercom、Fathom 等共享平台，不因本次兼容补充整体归入 AI；也不按无关 ASN 分类。

## Cursor 补充域名（并入 AI-Meta）

根据 Cursor 官方[登录要求](https://prod.cursor.com/help/troubleshooting/sign-in-domains)和[网络要求](https://prod.cursor.com/docs/enterprise/network-configuration)：

- 上游 MetaCubeX `cursor` 必须以后缀形式提供 `cursor.com`、`cursor.sh`、`cursorapi.com`、`cursor-cdn.com` 四个域名，缺少任一即判失败，AI-Meta 沿用上次发布的版本。
- `cursorvm.com` 后缀与 S3 精确主机 `anysphere-binaries.s3.us-east-1.amazonaws.com` 不来自上游，由生成器本地补入（`CURSOR_EXTRA`），合并后再检查这些 Cursor 规则都被 AI-Meta 覆盖。后缀规则覆盖多层子域名；S3 精确规则不扩展到其他 S3 服务。
- 官方下载域名 `downloads.cursor.com`（位于 `cursor.com` 后缀之下）与上述 S3 主机属于 [AI 下载主机](#ai-download-hosts)：最终 HighTraffic 包含它们时只发布在 HighTraffic，否则留在 AI-Meta。

<a id="high-traffic"></a>

## 高流量（HighTraffic）

- 视频：MetaCubeX `youtube`、`twitch`、`tiktok` 全部规则（含 `googlevideo.com`、`ytimg.com`、`yt3.googleusercontent.com` 等）。
- GitHub 下载与存储：`objects` / `release-assets` / `raw` / `media` / `github-releases` / `pkg-containers.githubusercontent.com`、`codeload.github.com`、`ghcr.io`，以及 MetaCubeX `github` 中精确列出的 S3（`github-production-*`、`github-cloud`）与 Actions 产物存储（`productionresultssa*.blob.core.windows.net`）。不使用 `amazonaws.com`、`windows.net` 等共享后缀。
- Google Drive 文件内容：`drive.usercontent.google.com`、`docs.googleusercontent.com`，以及同时满足关键词 `-docs` 与 `googleusercontent.com` 后缀的下载节点（`doc-*-docs.googleusercontent.com`）。
- Google Photos 文件内容：`photos.fife.usercontent.google.com`、`video-downloads.googleusercontent.com`、`lh3`–`lh6.googleusercontent.com`。`lh*` 也承载头像等 Google 图片，因此这些图片同样归入 HighTraffic。
- AI 下载主机：Hugging Face 文件 CDN，以及 Cursor、Claude、ChatGPT / Codex、Windsurf、Kiro、LM Studio 的安装包与更新主机（见[下文](#ai-download-hosts)）。

`drive.google.com`、`photos.google.com` 网页、账号登录，以及经 `www.googleapis.com` / `photoslibrary.googleapis.com` 的上传与 API 请求无法按域名与普通 Google 请求区分，留在 Google.list。`raw.githubusercontent.com` 归入高流量，会影响通过它下载订阅或规则的请求。

<a id="ai-download-hosts"></a>

### AI 下载主机（从 AI 产物移入 HighTraffic）

只收同时满足以下条件的精确主机：提供模型权重、安装包、更新包等大文件；不承担登录、API、上传或地区判定；属于单一厂商而非共享平台；原本被 AI-Meta / AI-Kelee 覆盖。每个主机都有官方文档或实际下载跳转作依据；Hugging Face 早期 CDN 只有文档、官方论坛说明与 DNS 依据，当前跳转未经过它们。

| 主机 | 用途 |
| --- | --- |
| `us.aws.cdn.hf.co`、`us.gcp.cdn.hf.co` | Hugging Face 当前的文件 CDN：`huggingface.co/<仓库>/resolve/...` 下载跳转到这里，Xet 分块也从这里下载 |
| `transfer.xethub.hf.co` | Hugging Face Xet 传输服务，按签名地址下载分块（[Xet 下载协议](https://huggingface.co/docs/xet/download-protocol)） |
| `cas-bridge.xethub.hf.co`、`cdn-lfs.hf.co`、`cdn-lfs-us-1.hf.co`、`cdn-lfs-eu-1.hf.co` | Hugging Face 早期的 Xet / LFS 下载 CDN，域名仍指向 CDN，作为备用路径保留 |
| `downloads.cursor.com`、`anysphere-binaries.s3.us-east-1.amazonaws.com` | Cursor 安装包、更新、扩展与 Remote SSH 服务端下载 |
| `downloads.claude.ai` | Claude Code 原生安装与自动更新、插件可执行文件、Claude 桌面版更新（[网络要求](https://code.claude.com/docs/en/network-config#network-access-requirements)） |
| `persistent.oaistatic.com` | ChatGPT / Codex 桌面版安装包与更新 |
| `windsurf-stable.codeiumdata.com` | Windsurf 安装包与更新 |
| `prod.download.desktop.kiro.dev`、`download.crew.kiro.dev` | Kiro 安装包与自动更新（[防火墙说明](https://kiro.dev/docs/privacy-and-security/firewalls/)）、Kiro Crew 安装包 |
| `installers.lmstudio.ai` | LM Studio 安装包 |

同厂商的网站、登录与 API 仍在 AI 产物、走 AI服务：`huggingface.co` / `hf.co`（含 Xet API `cas-server.xethub.hf.co`）、`claude.ai` / `anthropic.com`、`chatgpt.com` / `openai.com` 及网页资源 `cdn.oaistatic.com`、`cursor.com` / `cursor.sh`、`codeium.com`、`kiro.dev`、`lmstudio.ai` 的其余子域名。HighTraffic 中的下载主机都是精确规则，不扩展到子域名，也不使用 `hf.co`、`amazonaws.com` 等整段后缀。

下载主机的归属按最终 HighTraffic（本次新建或沿用的版本）是否包含该精确主机决定：包含则走 HighTraffic，并从 AI-Meta / AI-Kelee 中去掉完全相同的条目；不包含（例如沿用的旧版本还没有这些主机，或没有可沿用的版本）则留在 AI 产物、走 AI服务。留在 AI 产物的前提是 AI 上游仍以父后缀（如 `hf.co`、`claude.ai`、`oaistatic.com`）覆盖这些主机，Cursor 的 S3 主机则由生成器补入 AI-Meta；满足这一前提，它们才不会从所有列表中消失。HighTraffic 的规则数下限不计这些下载主机，避免它们掩盖上游缩水。

AI 优先仍然成立：若 AI 源出现与下载主机同名的后缀规则（如 `DOMAIN-SUFFIX,anysphere-binaries.s3.us-east-1.amazonaws.com`），且去重后仍然保留，HighTraffic 中对应的下载主机会被去掉并记录警告，流量留在 AI。若 AI 已有更宽的父后缀（如 `claude.ai`），同名后缀 `downloads.claude.ai` 在去重时就被父后缀吸收，下载主机仍归 HighTraffic。HighTraffic 上游若出现会覆盖已移出主机的更宽后缀（如 `s3.us-east-1.amazonaws.com`），这条后缀同样会被去掉并记录警告，不会吃到其他 S3 租户。

## 来源与许可证

- [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)：仓库许可证为 [GPL-3.0](https://github.com/MetaCubeX/meta-rules-dat/blob/master/LICENSE)，域名数据上游包括 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)。
- [可莉 / luestr/ProxyResource](https://github.com/luestr/ProxyResource)：[CC BY-NC-SA 4.0](https://github.com/luestr/ProxyResource/blob/main/LICENSE)。

各产物保留来源、转换说明和许可证链接，可莉与 MetaCubeX 来源分别输出，不将它们改标为同一种许可证。此仓库不保证服务可用性或账号状态。
