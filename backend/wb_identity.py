# -*- coding: utf-8 -*-
"""wb_identity.py - 出站身分 (WorkBuddy 桌面端 / 官方 VSCode 插件 / 官方 CodeBuddy CLI)

支援三套出站身分:
  1. WorkBuddy 独立桌面客户端 (workbuddy / desktop / wb):
     - X-IDE-Type / X-IDE-Name: WorkBuddy
     - X-Product: SaaS
     - X-Agent-Intent: craft、X-Agent-Purpose: conversation、X-Agent-Type: main
     - 国际版端点: www.workbuddy.ai
       实测 5.12.5（官方 WorkBuddy AI 5.12.5 国际版桌面端 + 内置 CLI 2.181.0）:
         X-IDE-Version: 5.12.5
         User-Agent: WorkBuddy/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0
     - 国内版端点: copilot.tencent.com（无对应抓包，维持 5.5.6 与原 UA）

  2. 官方 VSCode 扩展 (vscode / vsc):
     - X-IDE-Type / X-IDE-Name: VSCode
     - X-Product: SaaS
     - UA: VSCode/<宿主版本> CodeBuddy/<扩展版本>
     - 国际版端点: www.workbuddy.ai，国内版端点: www.workbuddy.cn
     - 版本与头族取自官方扩展 4.12.39997873（Open VSX
       `Tencent-Cloud.coding-copilot` 解包源码）：product.json 里
       productName=CodeBuddy、platform=VSCode、deploymentType=SaaS、
       productVersion=4.12.39997873；UA 由
       UserAgentHttpInterceptor.buildUserAgent 拼成
       `<platform>/<platformVersion> <productName>/<productVersion>`，
       platformVersion 是宿主的 VSCode 版本（扩展从 vscode.env 取），
       hub 没有宿主，默认 1.119.0，可用 WB_VSCODE_IDE_VERSION 覆盖。

  3. 官方 CodeBuddy CLI (cli):
     - 公开 npm 包 @tencent-ai/codebuddy-code 2.181.0 的 product.json：
       productName=CodeBuddy、applicationName 为空、platform=CLI、endpoint=
       https://www.codebuddy.ai、DefaultModelOptimizationOff=false。
       （WorkBuddy 5.12.5 桌面包内置的是同一份 @genie/agent-cli 2.181.0 的
       WorkBuddy 变体：productName=WorkBuddy AI、applicationName=workbuddy-ai、
       endpoint=workbuddy.ai、DefaultModelOptimizationOff=true；桌面 sidecar
       再用 CLIENT_INFO_PLATFORM=WorkBuddy / PRODUCT_VERSION=5.12.5 /
       USER_AGENT_EXTENSION=CLI/2.181.0 覆盖，所以桌面 UA 是三段，见上。）
     - X-IDE-Type / X-IDE-Name: CLI、X-IDE-Version: 2.181.0
     - X-Product: SaaS
     - X-Agent-Intent: craft、X-Agent-Purpose: conversation、X-Agent-Type: main、
       X-Agent-Runtime: other
     - UA: CLI/2.181.0 CodeBuddy/2.181.0（public product.json 的 buildUserAgent：
       platform/2.181.0 + (applicationName||productName)/productVersion；adapter
       先删掉 SDK 的 user-agent，CLI 也没有 userAgentExtension，所以只有两段。
       注意直接跑桌面包里的 WorkBuddy 变体会得到 CLI/2.181.0
       workbuddy-ai/2.181.0，不是公开 CLI 形态。）
     - OpenAI Node SDK 7.39.0 的 x-stainless-* 指纹头（见
       cli_stainless_headers()；默认固定为抓包宿主的 MacOS / arm64 / v22.21.1，
       不跟随网关进程所在系统，可用 WB_IDENTITY_OS / WB_IDENTITY_ARCH /
       WB_IDENTITY_NODE_VERSION 覆盖）
     - X-Private-Data：个人号 false、企业号 true（public product.json 的
       DefaultModelOptimizationOff=false → resolveModelOptimizationEnabled 默认
       为 true，getCustomHeaders 写 "false"；WorkBuddy 桌面变体默认 true，故桌面
       身份是 true）
     - chat 请求体：JSON.stringify 紧凑形态 + gzip（productFeatures.RequestBodyGzip）
       + cache_retention=long；不带 metadata / conversation_id /
       previous_response_id；X-Root-Request-ID 主对话会发，值 = 本轮
       X-Conversation-Request-ID
     - 国际版端点: www.workbuddy.ai（官方 product.json 是 www.codebuddy.ai；本网关
       因解析不了 codebuddy.ai 走 workbuddy.ai，属已知 endpoint 差异），国内版
       端点: copilot.tencent.com
     取值来源：官方 WorkBuddy 5.12.5 桌面端内置 @genie/agent-cli 2.181.0 解包核对
     （product.json 的产品常量、dist 里的 header 常量 / buildUserAgent /
     请求头组装 / 请求体处理器）。

三套身分都带官方客户端的会话头族（X-Conversation-ID / -Request-ID /
-Message-ID / -Root-Request-ID）：缺了它会触发上游的渠道校验，回 400 /
code 11-128（`conversation id missing`）。ID 形态按 5.8.4 实测：会话 id 是带
连字符的 UUID，请求/消息 id 是 32 位无连字符 hex（UUIDv7），见 uuid7。
"""

import gzip
import hashlib
import io
import json
import os
import platform
import secrets
import threading
import time
import uuid
import zlib

import wb_settings

# 5.12.5 实测（国际版桌面客户端 5.12.5 官方包 + 真机抓包）: 对话请求的版本号与 UA。
# UA 末段 CLI/2.181.0 是客户端内置 CLI 的版本（@genie/agent-cli package.json），
# 不是桌面端自己的版本。
DESKTOP_VERSION_INTL = "5.12.5"
DESKTOP_CLI_INTL = "2.181.0"
# 对话请求由客户端内置 CLI 子进程发出，该进程带 CLIENT_INFO_IDE_TYPE=WorkBuddy
# （sidecar-manager.js 硬编码），buildUserAgent 里 platform 段取它、application
# 段取 product.json 的 applicationName（国际版为 workbuddy-ai），所以首段是大写
# WorkBuddy、次段是小写 workbuddy-ai。
# 注意 Electron 主进程自己发的旁路请求（msg-center / conversations）UA 是
# workbuddy-ai/... workbuddy-ai/...，两者不是同一条链路，别照抄错。
DESKTOP_UA_INTL = (
    f"WorkBuddy/{DESKTOP_VERSION_INTL} workbuddy-ai/{DESKTOP_VERSION_INTL} CLI/{DESKTOP_CLI_INTL}"
)
# CN version defaults from workbuddy2api-panel v2026.11.21.939.
DESKTOP_VERSION_CN = "5.11.3"
DESKTOP_CLI_CN = "2.176.0"
DESKTOP_UA_CN = (
    f"WorkBuddy/{DESKTOP_VERSION_CN} WorkBuddy/{DESKTOP_VERSION_CN} CLI/{DESKTOP_CLI_CN}"
)

#: 公开 CodeBuddy CLI 的版本号：npm 包 @tencent-ai/codebuddy-code@2.181.0
#: （与 WorkBuddy 5.12.5 桌面端内置 @genie/agent-cli 2.181.0 同版本）。
#: public product.json 的 platform=CLI、productName=CodeBuddy、applicationName
#: 为空，没有覆盖 platformVersion / productVersion；2.181.0 实跑抓包得到
#: UA CLI/2.181.0 CodeBuddy/2.181.0、X-IDE-Version 2.181.0。
DEFAULT_IDE_VERSION = "2.181.0"
#: 官方 CLI 的 UA 公式（dist 里的 buildUserAgent）：
#:   <platform>/<platformVersion> + <applicationName|productName>/<productVersion>
#:   + 可选 userAgentExtension
#: 公开 CLI 的 product.json：platform=CLI、productName=CodeBuddy、applicationName
#: 为空；CLI 没有 CLIENT_INFO_USER_AGENT_EXTENSION，adapter 又会先删掉 SDK
#: 的 `user-agent` 头（SDK 的 Headers 实例键已小写化），所以 buildUserAgent
#: 的入参是空串，最终只有两段。桌面包里的 WorkBuddy 变体没有桌面 env 时
#: 则是 CLI/2.181.0 workbuddy-ai/2.181.0；桌面 sidecar 注入 CLIENT_INFO_*
#: 后是 WorkBuddy/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0，属于 desktop 身份。
#: 官方 CLI / 桌面 sidecar 的 chat 请求由 OpenAI Node SDK 7.39.0 发出，SDK
#: 自带一组 x-stainless-* 指纹头。值取自 SDK 7.39.0 的默认值；抓包的官方
#: 客户端运行在 macOS arm64 上（Electron 37 / Node v22.21.1），所以默认固定为
#: MacOS / arm64，而不是跟随网关宿主的 Linux / x64。可用
#: WB_IDENTITY_OS / WB_IDENTITY_ARCH / WB_IDENTITY_NODE_VERSION 覆盖。
#: 头名按官方 wire 小写（SDK 的 Headers 迭代时键已小写化）。官方 SDK 不发
#: x-stainless-timeout。
def _identity_os():
    override = str(os.environ.get("WB_IDENTITY_OS") or "").strip()
    if override:
        return override
    return "MacOS"


def _identity_arch():
    override = str(os.environ.get("WB_IDENTITY_ARCH") or "").strip()
    if override:
        return override
    return "arm64"


def desktop_chat_compat_enabled(accounts_dir=None):
    """Opt in to desktop chat headers without changing billing or other products."""
    value = os.environ.get("WB_DESKTOP_CHAT_COMPAT")
    if value is not None:
        return value.strip() == "1"
    if accounts_dir:
        return wb_settings.desktop_chat_compat(accounts_dir)
    return False


def cli_stainless_headers():
    """官方 OpenAI Node SDK 7.39.0 的 x-stainless-* 指纹头（无 timeout）。"""
    return {
        "x-stainless-arch": _identity_arch(),
        "x-stainless-lang": "js",
        "x-stainless-os": _identity_os(),
        "x-stainless-package-version": sdk_version(),
        "x-stainless-retry-count": "0",
        "x-stainless-runtime": "node",
        "x-stainless-runtime-version": (
            str(_VERSION_OVERRIDES.get("node") or "").strip()
            or str(os.environ.get("WB_IDENTITY_NODE_VERSION") or "").strip()
            or node_version()),
    }
#: X-Agent-Runtime：官方枚举 AGENT_RUNTIMES = local-agent / cloud-agent /
#: agent-agent；解析函数对未知/缺省值回 "other"（默认 other，可由 env 或
#: session meta 覆盖）。主对话没有覆盖时就是 other。
CLI_AGENT_RUNTIME = "other"
#: 官方 product.json 的 productFeatures.RequestBodyGzip = true → 官方 CLI 的
#: chat 请求体默认 gzip 压缩，带这个请求头。JSON 仍是 JSON.stringify 的紧凑形态。
REQUEST_CONTENT_ENCODING = "gzip"
#: 官方 CLI 在 chat 请求体里注入的字段：模型请求处理器看到 body 没有
#: cache_retention 就补上（resolveCacheRetention；默认 "long"，只有设了
#: CODEBUDDY_DISABLE_PROMPT_CACHING_1H 才 "short"）。
CLI_CACHE_RETENTION = "long"
#: OpenAI client-only chat hints; never forward to upstream chat endpoints.
CLIENT_ONLY_CHAT_FIELDS = ("store", "prompt_cache_retention")
#: 官方 CLI 的 chat 请求体不带这几个字段（Responses API 的字段 / 客户端自定义
#: metadata）。网关会把客户端 payload 原样带出去，CLI 身份下要剔掉。
CLI_BODY_DROP_FIELDS = (
    "metadata",
    "conversation_id",
    "previous_response_id",
) + CLIENT_ONLY_CHAT_FIELDS

# 官方 VSCode 扩展 4.12.39997873（Open VSX `Tencent-Cloud.coding-copilot`，
# 解包源码的 product.json）：productName=CodeBuddy、platform=VSCode、
# deploymentType=SaaS、productVersion=4.12.39997873。
# UA 由 UserAgentHttpInterceptor.buildUserAgent 拼成
# `<platform>/<platformVersion> <productName>/<productVersion>`；其中
# platformVersion 是宿主的 VSCode 版本（扩展从 vscode.env 取），hub 没有宿主，
# 默认 1.119.0，可用 WB_VSCODE_IDE_VERSION 覆盖。
VSCODE_PRODUCT_VERSION = "4.12.39997873"
VSCODE_IDE_VERSION = "1.119.0"
VSCODE_PLATFORM = "VSCode"
VSCODE_PRODUCT_NAME = "CodeBuddy"


def vscode_ide_version():
    """宿主 VSCode 版本（官方取 vscode.env；hub 没有宿主，默认 1.119.0）。

    可用 WB_VSCODE_IDE_VERSION 覆盖，跟你的实际宿主 IDE 版本对齐。
    """
    return (str(_VERSION_OVERRIDES.get("vscode_ide") or "").strip()
            or str(os.environ.get("WB_VSCODE_IDE_VERSION") or "").strip()
            or VSCODE_IDE_VERSION)


def vscode_ua():
    return "%s/%s %s/%s" % (VSCODE_PLATFORM, vscode_ide_version(),
                            VSCODE_PRODUCT_NAME, vscode_product_version())
# 官方 HttpEnvRouteInterceptor：developerMode 关闭时固定 production。
VSCODE_ENV_ID = "production"

# 旧名字（VSCode 分支最初把宿主版本/扩展版本叫成 WorkBuddy_*）保留成别名，
# 免得外部脚本按老名字取值时断掉。
DEFAULT_WORKBUDDY_IDE_VERSION = VSCODE_IDE_VERSION
DEFAULT_WORKBUDDY_PRODUCT_VERSION = VSCODE_PRODUCT_VERSION

#: 默认版本号：抓包 / 官方包解包核对过的值。面板上「出站身份版本号」列出的
#: 就是这一组；只有这组值有对应的头族与请求体配套。
_VERSION_DEFAULTS = {
    "desktop_intl": DESKTOP_VERSION_INTL,
    "desktop_cn": DESKTOP_VERSION_CN,
    "desktop_cli": DESKTOP_CLI_INTL,
    "vscode_product": VSCODE_PRODUCT_VERSION,
    "vscode_ide": VSCODE_IDE_VERSION,
    "cli": DEFAULT_IDE_VERSION,
    "sdk": "7.39.0",
    "node": "v22.21.1",
}
#: 面板改过的版本号（settings.json 的 identity_versions）。只改发出去的字符串，
#: 不改头族、请求体与 ID 形态——那些是每个版本单独核对过的。
_VERSION_OVERRIDES = {}


def default_versions():
    """Default versions shown in the panel, including the CN CLI fallback."""
    return {**_VERSION_DEFAULTS, "desktop_cli_cn": DESKTOP_CLI_CN}


def configure_versions(overrides):
    """Apply panel-provided version overrides (empty/unknown keys are ignored)."""
    global _VERSION_OVERRIDES
    clean = {}
    for key in _VERSION_DEFAULTS:
        value = str((overrides or {}).get(key) or "").strip()
        if value:
            clean[key] = value
    _VERSION_OVERRIDES = clean
    return dict(clean)


def _version(key):
    return str(_VERSION_OVERRIDES.get(key) or _VERSION_DEFAULTS[key])


def desktop_version(realm):
    return _version("desktop_cn" if realm == "cn" else "desktop_intl")


def desktop_ua(realm):
    app = desktop_version(realm)
    if realm == "cn" and "desktop_cli" not in _VERSION_OVERRIDES:
        cli = DESKTOP_CLI_CN
    else:
        cli = _version("desktop_cli")
    product = "WorkBuddy" if realm == "cn" else "workbuddy-ai"
    return "WorkBuddy/%s %s/%s CLI/%s" % (app, product, app, cli)


def _client_platform():
    """Lowercase OS platform token matching X-Client-Platform (macos/windows/linux)."""
    name = _identity_os().strip().lower()
    if name in ("macos", "darwin"):
        return "macos"
    if name in ("windows", "win32"):
        return "windows"
    return name or "macos"


def desktop_client_headers(realm):
    """Outbound X-Client-* trio shared by CN (5.11.3+) and Intl (5.11.7+) desktop captures."""
    return {
        "X-Client-Version": desktop_version(realm),
        "X-Client-Platform": _client_platform(),
        "X-Client-Product": "WorkBuddy" if realm == "cn" else "workbuddy-ai",
    }


def vscode_product_version():
    return _version("vscode_product")


def cli_version():
    return _version("cli")


def sdk_version():
    return _version("sdk")


def node_version():
    return _version("node")

PRODUCT_DESKTOP = "workbuddy"
PRODUCT_VSCODE = "vscode"
PRODUCT_CLI = "cli"
VALID_PRODUCTS = (PRODUCT_DESKTOP, PRODUCT_VSCODE, PRODUCT_CLI)


def normalize_product(value):
    """把各种写法收敛成 'workbuddy'、'vscode' 或 'cli'。"""
    v = str(value or "").strip().lower()
    if v in ("workbuddy", "wb", "desktop"):
        return PRODUCT_DESKTOP
    if v in ("vscode", "vsc", "ide"):
        return PRODUCT_VSCODE
    if v in ("cli", "codebuddy"):
        return PRODUCT_CLI
    return PRODUCT_DESKTOP


#: 国内版对话侧上游的默认 base。
CN_CHAT_BASE_DEFAULT = "https://copilot.tencent.com"


def _cn_chat_base_from_env():
    """读环境变量 WB_CN_CHAT_UPSTREAM（只在导入时读一次，改了要重启）。

    返回 (生效的 base, 被忽略的原始值)。没设或设成空串 = 默认地址，老部署行为不变；
    不是 http(s) 地址时忽略并回落默认，由启动日志提示（见 wb_proxy main）。

    为什么需要：copilot.tencent.com 从海外出口（如代理软件的全局模式）连接时 TLS 握手
    会被复位，国内版的对话、刷新 token、模型目录全部失败；www.workbuddy.cn 提供同一套
    接口且海外可达（官方桌面端当前即以它为 endpoint，VSCode 身分本来也走它）。
    """
    raw = (os.environ.get("WB_CN_CHAT_UPSTREAM") or "").strip()
    if not raw:
        return CN_CHAT_BASE_DEFAULT, ""
    base = raw.rstrip("/")
    scheme, sep, host = base.partition("://")
    if scheme not in ("http", "https") or not sep or not host:
        return CN_CHAT_BASE_DEFAULT, raw
    return base, ""


#: 国内版对话侧上游的生效 base；wb_accounts.REALM_CONFIGS["cn"] 与 wb_tasks.CHAT_BASE 都取它。
CN_CHAT_BASE, CN_CHAT_BASE_IGNORED = _cn_chat_base_from_env()

# 覆盖国内版 base 时 X-Domain（第二项）不跟着改：请求头优先用账号登录时记下的 domain，
# 这里只是兜底；换的只是"往哪发"。
_ENDPOINTS = {
    ("intl", PRODUCT_DESKTOP): ("https://www.workbuddy.ai", "www.workbuddy.ai"),
    ("intl", PRODUCT_VSCODE): ("https://www.workbuddy.ai", "www.workbuddy.ai"),
    # www.codebuddy.ai does not resolve on the networks this was measured on
    # (getaddrinfo fails; the system resolver hands back the 0.0.0.1 sinkhole),
    # so the international CLI identity rides the workbuddy.ai edge, which
    # accepts CLI headers and answers normally.
    ("intl", PRODUCT_CLI): ("https://www.workbuddy.ai", "www.workbuddy.ai"),
    ("cn", PRODUCT_DESKTOP): (CN_CHAT_BASE, "copilot.tencent.com"),
    ("cn", PRODUCT_VSCODE): ("https://www.workbuddy.cn", "www.workbuddy.cn"),
    ("cn", PRODUCT_CLI): (CN_CHAT_BASE, "copilot.tencent.com"),
}


def endpoint_for(realm, product):
    """回传 (chat base URL, X-Domain)。身分换了，端点也要跟着换。"""
    key = ("cn" if realm == "cn" else "intl", normalize_product(product))
    return _ENDPOINTS[key]


def domain_for_realm(realm):
    """X-Domain 的值（预设桌面端）。"""
    return endpoint_for(realm, PRODUCT_DESKTOP)[1]


def uuid7():
    """RFC 9562 UUIDv7：48 位毫秒时间戳打头、后面是随机位，时间有序。

    5.8.4 客户端的请求/消息 id 就是这个形态（去连字符即 32hex）。上游不校验
    版本号：抓包里 main 对话的 X-Conversation-ID 实际是 v4、辅助请求是 v7，
    两种都被正常接受（200），所以形态只求贴近，不承担语义。
    """
    ms = int(time.time() * 1000) & ((1 << 48) - 1)
    rand_a = secrets.randbits(12)
    rand_b = secrets.randbits(62)
    return uuid.UUID(int=(ms << 80) | (0x7 << 76) | (rand_a << 64)
                     | (0b10 << 62) | rand_b)


def new_conversation_id():
    """X-Conversation-ID：带连字符的 UUID（5.8.4 实测形态）。"""
    return str(uuid7())


def conversation_id_for(uid, session_key):
    """按「账号 + 会话键」稳定派生一个会话 id（带连字符的 UUID）。

    官方客户端在同一个会话里始终复用同一个 X-Conversation-ID（抓包里主对话
    是 UUIDv4、辅助请求是 v7，两种都被接受）；网关以前每个请求都现生成一个，
    等于把一次多轮对话拆成上千个「一次性会话」，与人类客户端的画像不符。
    这里按账号 + 会话键做稳定派生：同一账号的同一会话多轮复用同一个 id，
    不同账号 / 不同会话互不相同——既贴近官方语义，又不会成为跨账号关联键
    （把同一段会话的 id 发给多个账号才是关联键）。

    没有会话键（客户端没带）时返回空串，调用方保持原来的「每请求新生成」。
    """
    key = str(session_key or "").strip()
    if not key:
        return ""
    digest = hashlib.sha256(("%s|%s" % (uid or "", key)).encode("utf-8")).hexdigest()
    h = list(digest[:32])
    h[12] = "4"          # UUID 版本位
    h[16] = "a"          # RFC 4122 变体位
    h = "".join(h)
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


def new_message_id():
    """X-Request-ID / X-Conversation-Message-ID / -Request-ID / -Root-Request-ID：
    32 位无连字符 hex（5.8.4 实测形态）。"""
    return uuid7().hex


def new_turn_request_id():
    """一轮 user send 的 X-Conversation-Request-ID。

    官方 CLI 的语义（getEffectiveConversationRequestId）：这个 id 在「一次 user
    send」开始时生成，这一轮里所有请求（含重试）复用它；只有 message id
    （X-Request-ID = X-Conversation-Message-ID）是每请求新生成的。所以它必须由
    调用方在重试循环外生成一次再传进 build_identity_headers（见
    wb_proxy.open_upstream），不能放在身份构造里每请求现生成。
    """
    return new_message_id()


#: 官方 CLI 的 X-Conversation-ID 就是会话的 session.id：同一个会话里恒定，换
#: 会话换新值（进程重启换新也符合「每进程一个会话」的官方语义）。网关按
#: (账号 uid, 会话键) 映射成同一个 id，进程内缓存复用——绝不能每请求现生成，
#: 那会把每次请求都变成一次「一次性会话」，是反作弊眼里最明显的非人类形态。
def _identity_gzip_os():
    """Node/zlib gzip OS 字节：模拟宿主为 Windows 时 10，否则 Unix=3。

    官方 macOS / Linux 的 Node zlib 写 OS=3；Windows 构建写 OS=10。网关默认
    模拟 macOS（MacOS/arm64），所以不能跟随网关自身 zlib 的编译平台，否则在
    Windows 上跑网关会发出 OS=10 却同时声称 X-Client-Platform: macos。
    设置 WB_IDENTITY_OS=Windows/win32 冒充 Windows 客户端时才改为 10。
    """
    return 10 if _identity_os().strip().lower() in ("windows", "win32") else 3


def gzip_body(data):
    """把已经序列化好的 chat 请求体 gzip 掉（官方 RequestBodyGzip 行为）。

    productFeatures.RequestBodyGzip = true → 官方 CLI / 桌面 sidecar 的 chat
    请求体默认 gzip，并带 Content-Encoding: gzip。Node zlib 默认 level 6 的
    gzip 头固定为 ``1f8b08000000000000`` + OS 字节（MTIME=0、XFL=0；Unix=3，
    Windows=10，随模拟宿主见 _identity_gzip_os()）；deflate 负载由
    zlib.compressobj(wbits=31, level=6) 产生。
    """
    comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=31)
    packed = bytearray(comp.compress(data) + comp.flush())
    if len(packed) >= 10:
        packed[9] = _identity_gzip_os()
    return bytes(packed)


def trace_headers(with_parent=False):
    """对话请求带的链路头族（traceparent / b3 / X-B3-* / X-Trace-ID）。

    5.12.5 桌面 sidecar 与 CLI 2.181.0 的 main 请求都是子 span：b3 四段、
    X-B3-ParentSpanId 存在。网关没有真实父子关系，合成一个 per-request 父
    span，保持各头同源。with_parent=False 仅保留给旧调用方。
    """
    trace = secrets.token_hex(16)
    span = secrets.token_hex(8)
    parent = secrets.token_hex(8)
    headers = {
        "traceparent": "00-%s-%s-01" % (trace, span),
        "b3": ("%s-%s-1-%s" % (trace, span, parent) if with_parent
               else "%s-%s-1" % (trace, span)),
        "X-B3-TraceId": trace,
    }
    if with_parent:
        headers["X-B3-ParentSpanId"] = parent
    headers["X-B3-SpanId"] = span
    headers["X-B3-Sampled"] = "1"
    headers["X-Trace-ID"] = trace
    return headers


def new_request_trace_id():
    """`X-Request-Trace-Id`：官方 CustomHeadersHttpProxyInterceptor 每个请求新生成
    一个 `generateUUUID()`（模块 338803：优先 `crypto.randomUUID()`，返回**带连字符**
    的 UUID），直接写进头里、没有去连字符。这里保持同一形态。
    """
    return str(uuid.uuid4())


def vscode_trace_headers():
    """官方 VSCode 扩展 4.12.39997873 的链路头族（B3，无 traceparent）。

    官方 model-provider 的 trace span 头（`OpenTelemetrySpan.requestHeaders`）：
    `X-Trace-ID` = `X-B3-TraceId` = traceId；`X-B3-SpanId` 是每请求随机的
    16 hex；`X-B3-ParentSpanId` 来自父 span；`b3` 是
    `<traceId>-<spanId>-1-<parentSpanId>`（四段）；`X-B3-Sampled` 固定 1。
    官方自身代码里没有 `traceparent`（只有第三方埋点库会发），所以这里不加。
    网关没有真实的父子 span：合成一个父 span id，既保证 b3 恒为四段，又保证
    b3 尾段与 `X-B3-ParentSpanId` 同源。
    """
    trace = secrets.token_hex(16)
    span = secrets.token_hex(8)
    parent = secrets.token_hex(8)
    return {
        "X-Trace-ID": trace,
        "b3": "%s-%s-1-%s" % (trace, span, parent),
        "X-B3-TraceId": trace,
        "X-B3-ParentSpanId": parent,
        "X-B3-SpanId": span,
        "X-B3-Sampled": "1",
    }


def anonymous_api_key_user(token):
    """官方静态 API Key 的无用户态 UA/ID：anonymous_<key 末 8 位>。"""
    text = str(token or "")
    return "anonymous_" + text[-8:]


def display_model_name(model):
    """官方 growthEvent extra.requestModelName：按 - 分段首字母大写。"""
    parts = str(model or "").split("-")
    return "-".join((part[:1].upper() + part[1:]) if part else part
                    for part in parts)


def cli_version_from_ua(user_agent):
    for field in str(user_agent or "").split():
        if field.startswith("CLI/") and len(field) > 4:
            return field[4:]
    return DESKTOP_CLI_INTL


def build_identity_headers(product, realm, uid, token,
                           conversation_id=None, enterprise_id="",
                           tenant_id="", department="",
                           model=None, session_key=None, turn_request_id=None,
                           private_data=None, accounts_dir=None):
    """回传这一轮要用的身分标头。product = 'workbuddy' (桌面端), 'vscode' 或 'cli'。

    桌面端 / CLI 走 5.12.5 / CLI 2.181.0 的官方 sidecar 形态：OpenAI Node SDK
    7.39.0 的低写 x-stainless-*（无 timeout）、X-Requested-With、小写
    x-codebuddy-request、baggage canonical、四段 b3 + parent、X-Agent-Runtime
    other；静态 Key 用匿名用户 id 且不发 X-Domain。VSCode 保持扩展 4.12.
    39997873 的既有形态（由 Account.headers 浏览器头分支配套）。

    conversation_id 由调用方显式指定时优先使用；留空时：CLI / 桌面端在给了
    session_key 时按 (uid, session_key) 稳定派生带连字符 UUID，否则新生成
    带连字符 UUIDv7；VSCode 新生成 32hex。桌面端与 CLI 是同一套 sidecar/CLI
    代码，turn_request_id 在重试循环外生成一次、整轮复用（message id 仍每请求
    新生成）。
    """
    product = normalize_product(product)
    is_cn = (realm == "cn")
    explicit_conv = str(conversation_id or "").strip()
    if product == PRODUCT_VSCODE:
        conv = explicit_conv or new_message_id()
    else:
        conv = explicit_conv or conversation_id_for(uid, session_key) \
            or new_conversation_id()
    msg_id = new_message_id()
    conv_req_id = new_message_id()
    if product in (PRODUCT_CLI, PRODUCT_DESKTOP):
        conv_req_id = str(turn_request_id or "").strip() or new_message_id()

    static_auth = str(token or "").startswith(("ck_", "pt_"))
    user_id = (anonymous_api_key_user(token)
               if static_auth and product != PRODUCT_VSCODE
               else str(uid or "anonymous"))

    if product == PRODUCT_DESKTOP:
        client_ver = desktop_version(realm)
        headers = {
            "X-Requested-With": "XMLHttpRequest",
        }
        headers.update(cli_stainless_headers())
        headers.update({
            "X-Conversation-ID": conv,
            "X-Agent-Purpose": "conversation",
            "X-IDE-Type": "WorkBuddy",
            "X-IDE-Name": "WorkBuddy",
            "X-IDE-Version": client_ver,
            "X-Agent-Intent": "craft",
            "X-Agent-Runtime": CLI_AGENT_RUNTIME,
            "X-Client-Version": client_ver,
            "X-Client-Platform": _client_platform(),
            "X-Client-Product": "WorkBuddy" if is_cn else "workbuddy-ai",
            "X-Private-Data": "true",
            "x-codebuddy-request": "1",
        })
        if static_auth:
            headers["X-API-Key"] = str(token)
            headers["Authorization"] = "Bearer " + str(token or "")
        headers.update({
            "X-Request-ID": msg_id,
            "X-Conversation-Message-ID": msg_id,
            "X-Conversation-Request-ID": conv_req_id,
            "X-Root-Request-ID": conv_req_id,
            "X-Agent-Type": "main",
            "baggage": (
                "codebuddy.session_id=%s,codebuddy.conversation_request_id=%s"
                % (conv, conv_req_id)),
        })
        headers.update(trace_headers(with_parent=True))
        if not static_auth:
            headers["Authorization"] = "Bearer " + str(token or "")
        headers["X-User-Id"] = user_id
        if enterprise_id:
            headers["X-Enterprise-Id"] = str(enterprise_id)
            if department:
                headers["X-Department-Info"] = str(department)
            headers["X-Tenant-Id"] = str(tenant_id or enterprise_id)
        if not static_auth:
            headers["X-Domain"] = endpoint_for(realm, product)[1]
        headers["X-Product"] = "SaaS"
        headers["User-Agent"] = desktop_ua(realm)
    elif product == PRODUCT_VSCODE:
        # 官方 VSCode 扩展 4.12.39997873 的 chat 请求头（解包源码实锤）。
        headers = {
            "X-Agent-Intent": "craft",
            "X-Agent-Type": "main",
            "X-IDE-Type": VSCODE_PLATFORM,
            "X-IDE-Name": VSCODE_PLATFORM,
            "X-IDE-Version": vscode_ide_version(),
            "X-Product-Version": vscode_product_version(),
            "X-Env-ID": VSCODE_ENV_ID,
            "X-Product": "SaaS",
            "X-Domain": endpoint_for(realm, product)[1],
            "User-Agent": vscode_ua(),
            "X-User-Id": user_id,
            "Authorization": "Bearer " + str(token or ""),
            "X-Request-Trace-Id": new_request_trace_id(),
            "X-Conversation-ID": conv,
            "X-Conversation-Request-ID": conv_req_id,
            "X-Conversation-Message-ID": msg_id,
            "X-Request-ID": conv_req_id,
        }
        if model:
            now_ms = str(int(time.time() * 1000))
            headers["X-Model-ID"] = str(model)
            headers["monitor_promptPrepareStartTime"] = now_ms
            headers["monitor_httpSendTime"] = now_ms
        if not is_cn:
            headers["X-Private-Data"] = "true"
        headers.update(vscode_trace_headers())
    else:  # PRODUCT_CLI
        ide_version = cli_version()
        headers = {
            "X-Requested-With": "XMLHttpRequest",
        }
        headers.update(cli_stainless_headers())
        headers.update({
            "X-Conversation-ID": conv,
            "X-Agent-Purpose": "conversation",
            "X-IDE-Type": "CLI",
            "X-IDE-Name": "CLI",
            "X-IDE-Version": ide_version,
            "X-Agent-Intent": "craft",
            "X-Agent-Runtime": CLI_AGENT_RUNTIME,
            "X-Private-Data": "true" if enterprise_id else "false",
            "x-codebuddy-request": "1",
        })
        if static_auth:
            headers["X-API-Key"] = str(token)
            headers["Authorization"] = "Bearer " + str(token or "")
        headers.update({
            "X-Request-ID": msg_id,
            "X-Conversation-Message-ID": msg_id,
            "X-Conversation-Request-ID": conv_req_id,
            "X-Root-Request-ID": conv_req_id,
            "X-Agent-Type": "main",
            "baggage": (
                "codebuddy.session_id=%s,codebuddy.conversation_request_id=%s"
                % (conv, conv_req_id)),
        })
        headers.update(trace_headers(with_parent=True))
        if not static_auth:
            headers["Authorization"] = "Bearer " + str(token or "")
        headers["X-User-Id"] = user_id
        if enterprise_id:
            headers["X-Enterprise-Id"] = str(enterprise_id)
            if department:
                headers["X-Department-Info"] = str(department)
            headers["X-Tenant-Id"] = str(tenant_id or enterprise_id)
        if not static_auth:
            headers["X-Domain"] = endpoint_for(realm, product)[1]
        headers["X-Product"] = "SaaS"
        headers["User-Agent"] = "CLI/%s CodeBuddy/%s" % (ide_version, ide_version)

    # 静态 API Key（ck_/pt_）：vscode 分支仍按原口径把 X-API-Key 放末尾；
    # desktop / cli 已在官方顺序位置写入。
    if static_auth:
        if product == PRODUCT_VSCODE:
            headers["X-API-Key"] = str(token)
    if enterprise_id and product == PRODUCT_VSCODE:
        headers["X-Enterprise-Id"] = str(enterprise_id)
        if department:
            headers["X-Department-Info"] = str(department)
        headers["X-Tenant-Id"] = str(tenant_id or enterprise_id)
    elif department and product == PRODUCT_VSCODE:
        headers["X-Department-Info"] = str(department)

    if private_data in ("true", "false"):
        headers["X-Private-Data"] = private_data

    return headers


def inject_conversation_fields(body, conv_req_id):
    """Attach this turn's request id to the last user message without mutation.

    官方 5.12.5 抓包只注入 conversationRequestId 与缺省时的 agent=cli，不发
    startsNewUserRequest（旧版假定的字段已移除）。
    """
    request_id = str(conv_req_id or "").strip()
    if not isinstance(body, dict) or not request_id:
        return body
    msgs = body.get("messages")
    if not isinstance(msgs, list) or not msgs:
        return body
    idx = None
    for index in range(len(msgs) - 1, -1, -1):
        message = msgs[index]
        if (isinstance(message, dict)
                and str(message.get("role") or "").strip().lower() == "user"):
            idx = index
            break
    if idx is None:
        return body
    current = msgs[idx]
    existing = current.get("conversationRequestId")
    if isinstance(existing, str) and existing.strip():
        return body
    out = dict(body)
    new_msgs = list(msgs)
    updated = dict(current)
    updated["conversationRequestId"] = request_id
    if not str(updated.get("agent") or "").strip():
        updated["agent"] = "cli"
    new_msgs[idx] = updated
    out["messages"] = new_msgs
    return out


#: 官方 wire 头顺序（5.12.5 桌面 sidecar 抓包）。Go raw transport 用同一套
#: 顺序/大小写写 HTTP/1.1；Python 侧给 hybrid native 路径的 wire_headers 也按
#: 这里生成，保证两条链路逐项一致。
_WIRE_HEADER_ORDER = (
    "Accept", "Content-Type", "X-Requested-With",
    "x-stainless-arch", "x-stainless-lang", "x-stainless-os",
    "x-stainless-package-version", "x-stainless-retry-count",
    "x-stainless-runtime", "x-stainless-runtime-version",
    "X-Conversation-ID", "X-Agent-Purpose",
    "X-IDE-Type", "X-IDE-Name", "X-IDE-Version",
    "X-Agent-Intent", "X-Agent-Runtime",
    "X-Client-Version", "X-Client-Platform", "X-Client-Product",
    "X-Private-Data", "x-codebuddy-request",
)
_WIRE_HEADER_ORDER_STATIC_TAIL = ("X-API-Key", "Authorization")
_WIRE_HEADER_ORDER_BODY = (
    "X-Request-ID", "X-Conversation-Message-ID",
    "X-Conversation-Request-ID", "X-Root-Request-ID",
    "X-Agent-Type", "baggage", "Content-Encoding",
    "traceparent", "b3", "X-B3-TraceId", "X-B3-ParentSpanId",
    "X-B3-SpanId", "X-B3-Sampled", "X-Trace-ID",
)
_WIRE_HEADER_ORDER_TAIL = (
    "X-User-Id", "X-Enterprise-Id", "X-Department-Info",
    "X-Tenant-Id", "X-Domain", "X-Product", "User-Agent",
)


def wire_header_reserved(name):
    lower = str(name or "").lower()
    if lower in ("host", "connection", "content-length", "accept-encoding",
                 "transfer-encoding", "proxy-connection",
                 "proxy-authorization", "keep-alive", "upgrade", "te",
                 "trailer", "idempotency-key", "x-idempotency-key"):
        return True
    return lower.startswith("x-wb-internal-")


def build_wire_headers(headers):
    """按官方顺序/大小写返回 [(name, value)]，与 Go buildWireHeaders 一致。"""
    pairs = headers.items() if hasattr(headers, "items") else headers
    lookup = {}
    original = {}
    for name, value in pairs:
        text = str(name).strip()
        lower = text.lower()
        original[lower] = text
        lookup[lower] = "" if value is None else str(value)
    static_auth = bool(lookup.get("x-api-key"))
    order = list(_WIRE_HEADER_ORDER)
    if static_auth:
        order.extend(_WIRE_HEADER_ORDER_STATIC_TAIL)
    order.extend(_WIRE_HEADER_ORDER_BODY)
    if not static_auth:
        order.append("Authorization")
    order.extend(_WIRE_HEADER_ORDER_TAIL)
    out = []
    used = set()
    for name in order:
        lower = name.lower()
        if lower in used:
            continue
        used.add(lower)
        if lower not in lookup:
            continue
        value = lookup[lower]
        if wire_header_reserved(name) or "\r" in value or "\n" in value:
            continue
        out.append((name, value))
    for lower in sorted(k for k in lookup if k not in used):
        value = lookup[lower]
        if wire_header_reserved(lower) or "\r" in value or "\n" in value:
            continue
        used.add(lower)
        out.append((original.get(lower, lower), value))
    return out


#: 官方 chat body 顶层字段顺序（5.12.5 抓包：model, messages, tools,
#: temperature, max_tokens, stream, stream_options, reasoning_effort,
#: verbosity, extra_vars, cache_retention, reasoning_summary）。
CHAT_BODY_FIELD_ORDER = (
    "model", "messages", "tools", "tool_choice", "temperature", "top_p",
    "top_k", "max_tokens", "max_completion_tokens", "stream", "stream_options",
    "reasoning_effort", "reasoningEffort", "thinking", "verbosity",
    "presence_penalty", "frequency_penalty", "repetition_penalty", "min_p",
    "stop", "seed", "n", "logprobs", "top_logprobs", "logit_bias",
    "response_format", "parallel_tool_calls", "user", "extra_vars",
    "cache_retention", "reasoning_summary",
)


def js_string_length(value):
    """JS String.length（UTF-16 code units），growthEvent.inputLength 的口径。"""
    return len(str(value or "").encode("utf-16-le")) // 2


def _content_text_length(content):
    if isinstance(content, str):
        return js_string_length(content)
    if isinstance(content, list):
        total = 0
        for part in content:
            if not isinstance(part, dict):
                continue
            typ = str(part.get("type") or "").strip().lower()
            text = part.get("text")
            if (typ in ("", "text", "input_text")) and isinstance(text, str):
                total += js_string_length(text)
        return total
    return 0


def official_input_length(body):
    """最后一条 user 消息的文本总长（UTF-16 code units，对齐官方 growthEvent）。"""
    msgs = body.get("messages") if isinstance(body, dict) else None
    if not isinstance(msgs, list):
        return 0
    for message in reversed(msgs):
        if (isinstance(message, dict)
                and str(message.get("role") or "").strip().lower() == "user"):
            return _content_text_length(message.get("content"))
    return 0


def should_inject_reasoning_summary(body):
    if body.get("reasoning_summary") is not None:
        return False
    if isinstance(body.get("reasoning_effort"), str) and body["reasoning_effort"]:
        return True
    if isinstance(body.get("reasoningEffort"), str) and body["reasoningEffort"]:
        return True
    thinking = body.get("thinking")
    if isinstance(thinking, dict) and str(thinking.get("type") or "").lower() == "enabled":
        return True
    if isinstance(thinking, bool) and thinking:
        return True
    reasoning = body.get("reasoning")
    if isinstance(reasoning, dict) and isinstance(reasoning.get("effort"), str) and reasoning["effort"]:
        return True
    return bool(body.get("enable_thinking") is True)


def context_window_id_for(conv):
    """官方 harnessMetadata.contextWindowId：同一会话/上下文窗口内复用同一 id。

    官方 CLI 在 session.contextWindow.id 上保存该 id，只有上下文压缩/轮转
    （rotationPending）才换新并带 previousWindowId；普通多轮 chat 复用同一个
    带连字符 UUIDv7。网关没有持久 session，按 X-Conversation-ID 稳定派生一个
    UUIDv7 形态的 id，保证同一会话多轮不再每请求随机变化。
    """
    text = str(conv or "").strip()
    if not text:
        return new_conversation_id()
    digest = hashlib.sha256(("context-window|" + text).encode("utf-8")).hexdigest()
    h = list(digest[:32])
    h[12] = "7"
    h[16] = "a"
    h = "".join(h)
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


def build_official_extra_vars(body, conv, model, harness_version=""):
    """5.12.5 官方 sidecar / CLI 的 extra_vars 结构（值均为 JSON 字符串）。"""
    conv = str(conv or "").strip()
    if not conv:
        return None
    version = str(harness_version or "").strip() or DESKTOP_CLI_INTL
    growth = [{
        "eventCode": "chat_request_send",
        "id": conv,
        "extra": {
            "inputLength": official_input_length(body),
            "requestModelId": str(model or ""),
            "requestModelName": display_model_name(model),
            "mode": "unknown",
            "command": "",
        },
    }]
    harness = {
        "schemaVersion": 1,
        "harnessVersion": version,
        "stepIndex": 0,
        "contextWindowId": context_window_id_for(conv),
        "agent": {"depth": 0},
    }
    dump = lambda obj: json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return {
        "growthEvent": dump(growth),
        "harnessMetadata": dump(harness),
        "initiator": "user",
        "interactionType": "prompt",
    }


def prepare_chat_body(body, conv, turn, model, user_agent=""):
    """按官方 5.12.5 SDK 路径改写 chat body（不修改入参、保持顶层字段顺序）。

    - 剔除 metadata / conversation_id / previous_response_id / store /
      prompt_cache_retention；
    - 缺省补 cache_retention=long；有 reasoning_effort/thinking 时补
      reasoning_summary=auto；
    - 最后一条 user 消息补 conversationRequestId=turn、缺省 agent=cli；
    - 缺省补 extra_vars（growthEvent / harnessMetadata / initiator /
      interactionType），harnessVersion 取 UA 里的 CLI 版本。
    """
    if not isinstance(body, dict):
        return body
    out = {k: v for k, v in body.items()
           if k not in CLI_BODY_DROP_FIELDS}
    if out.get("cache_retention") is None:
        out["cache_retention"] = CLI_CACHE_RETENTION
    if should_inject_reasoning_summary(out):
        out["reasoning_summary"] = "auto"
    out = inject_conversation_fields(out, turn)
    if out.get("extra_vars") is None:
        extra = build_official_extra_vars(
            out, conv, model, cli_version_from_ua(user_agent))
        if extra is not None:
            out["extra_vars"] = extra
    ordered = {}
    for key in CHAT_BODY_FIELD_ORDER:
        if key in out:
            ordered[key] = out[key]
    for key in sorted(k for k in out if k not in ordered):
        ordered[key] = out[key]
    return ordered
