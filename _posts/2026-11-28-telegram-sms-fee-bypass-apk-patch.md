---
layout: post
title: "绕过 Telegram 官方客户端 1.49 美元登录费：从 MTProto 协议文档到 APK 补丁的完整实录"
date: 2026-11-28 11:30:00 +0800
author: Security Researcher
categories: [Android, 逆向工程]
tags: [Telegram, MTProto, APK逆向, apktool, smali, api_id, 重打包, Android安全, 协议分析]
description: "一次真实排障记录：官方 Telegram 安卓客户端在登录时弹出 One-time SMS Fee（1.49 美元），不付费就无法收到验证码。最终通过阅读官方 MTProto 文档定位到根因——该收费响应只发给官方 App——再把 APK 里的 api_id/api_hash 换成第三方客户端的值，让服务端改走 sentCodeTypeApp，验证码直接推到已登录的桌面端。文章包含完整拆包、定位、smali 补丁、重打包签名、安装登录、换回官方包并保留会话（pm uninstall -k）的全过程，以及 Frida/Telethon/QR 等失败路线的复盘。"
---

> **免责声明**：本文记录的是**本人在自己的账号、自己的设备**上解决登录问题的过程，所有操作对象都是本人拥有完全控制权的手机与账号。文中涉及修改 APK、使用第三方 api_id 等做法，属于平台服务条款的灰色地带，请勿用于他人账号、请勿二次分发修改版安装包，也不要把它当成"免费薅羊毛"的手段。协议细节均来自 Telegram 官方公开文档，本文的价值在于展示"读文档 → 定位 → 最小改动 → 验证 → 回滚"这条工程路径。

---

## 0. 先说结论

这次的问题看起来像"付费墙"，实际上是一个**客户端身份识别**问题。

一句话版本：

> Telegram 服务端是否弹出"付费收验证码"，取决于**你用的是哪个客户端（api_id）**，而不是你的手机号本身。官方安卓客户端的 api_id 是 `4`，服务端一看到它就返回"付费"响应；把它改成任意一个第三方客户端的 api_id，服务端就改走普通送码流程——而这个账号已经有登录中的桌面端，于是验证码以 `777000` 服务消息的形式直接推到了桌面上。

具体改动只有两行 smali：

```diff
-    const/4 v0, 0x4                                    # api_id = 4（Telegram 官方安卓）
-    const-string v0, "014b35b6184100b085b0d0572f9b5103"  # 官方 api_hash
+    const/16 v0, 0x40ef                                 # api_id = 16623（Plus Messenger）
+    const-string v0, "8c9dbfe58437d1739540f5d53c72ae4b"  # Plus 的 api_hash
```

改完重打包、签名、装上去，登录流程就正常了。最后再用 `pm uninstall -k` 把官方原版包换回来，登录状态原封不动。

下面是完整过程，包括所有走过的弯路。

---

## 1. 现象：那个 1.49 美元的弹窗

在官方 Telegram 安卓客户端（`org.telegram.messenger`，13.3.1，versionCode 73461）里输入手机号 `+86 1xx xxxx xxxx`，点"下一步"，界面没有进入验证码输入页，而是弹出一个收费页：

- 标题类似 **"One-time SMS Fee"**
- 说明大意：由于该地区短信成本较高，需要支付一笔一次性费用才能发送验证码
- 金额 **1.49 USD**
- 附带一个"联系支持"的邮箱和邮件主题

这不是 UI 上的恶作剧，也不是账号被风控，而是一个正式的协议响应。在 APK 里能直接找到对应的 TL 对象：

```text
smali/org/telegram/tgnet/TLRPC$TL_auth_sentCodePaymentRequired.smali
    .field public static final constructor:I = -0x77d8141   # 0xF8827EBF
```

它的字段和官方文档完全一致：

```tl
auth.sentCodePaymentRequired#f8827ebf
    store_product:string
    phone_code_hash:string
    support_email_address:string
    support_email_subject:string
    premium_days:int
    currency:string
    amount:long
    = auth.SentCode;
```

也就是说：`auth.sendCode` 这个请求，服务端**没有**回一个正常的 `auth.sentCode`，而是回了 `auth.sentCodePaymentRequired`。**此时根本没有验证码被发出**——不是"短信发了但要收钱"，而是"连短信都没发"。

这一点非常关键，后面会反复用到：**你无法通过隐藏弹窗、伪造输入来绕过它，因为服务端压根没生成验证码。**

界面的处理逻辑在混淆后的 `LoginActivity` 里（`smali_classes3/org/telegram/ui/bf0.smali`），方法 `y1(Bundle, auth_SentCode, boolean)`：

```smali
instance-of v0, p2, Lorg/telegram/tgnet/TLRPC$TL_auth_sentCodePaymentRequired;
...
iget-object v0, p2, ...->store_product:Ljava/lang/String;
invoke-virtual {p1, p3, v0}, Landroid/os/BaseBundle;->putString(...)V
...
const/16 p2, 0x12
invoke-virtual {p0, p2, v2, p1, v2}, Lorg/telegram/ui/bf0;->M1(IZLandroid/os/Bundle;Z)V
```

它把 `store_product`、`phone_code_hash`、`support_email_address`、`support_email_subject`、`currency`、`premium_days`、`amount` 塞进 Bundle，然后切到 fragment 状态 `0x12`——也就是那个收费页。

顺带说明：`phone_code_hash` 也在响应里，理论上拿到它就可以直接调 `auth.signIn`。但**没有验证码**，这个 hash 毫无用处。这正是"改客户端"路线和"改 UI"路线的分水岭。

---

## 2. 关键线索：官方文档里的一句话

真正解决问题的不是反编译，而是文档。Telegram 的 API 文档在 auth 章节里有一节专门讲 **Paid auth**，原文大意是：

> 由于部分国家和运营商的短信验证码成本很高，Telegram 可能要求用户购买 Telegram Premium 才能继续登录/注册。**注意：这个构造函数只会返回给官方 App**；第三方 App 和非移动端的官方 App 可以使用其他任意送码方式（Telegram 内验证码、Fragment 验证码、邮箱验证码、未来的 auth token、QR 码、passkey）。

（原文见 <https://core.telegram.org/api/auth#paid-auth>，`auth.sentCodePaymentRequired` 的构造器文档里也重复了同一句。）

把这句话拆开看，信息量很大：

| 客户端类型 | 是否可能收到"付费"响应 |
| --- | --- |
| 官方**移动端** App（Android/iOS 官方包，api_id 4 等） | 会 |
| 第三方 App（Plus、Nicegram、Nagram、Telethon 等） | **不会** |
| 非移动端官方 App（Desktop、Web、macOS） | **不会** |

所以"付费门"的判定维度是**客户端身份**，手机号只决定"是否需要收费"这件事本身是否成立，而"是否把收费要求丢给你"取决于你是谁。

这也解释了为什么很多人的经验是"用第三方客户端就能登"——不是第三方客户端有什么魔法，而是服务端根本不会对它们返回这个响应。

### 2.1 一个反直觉的推论

既然只有官方**移动端**会中招，那"用官方桌面端登录"是不是也行？

- 桌面端确实不会收到付费响应；
- 但桌面端登录产生的是**桌面端自己的会话**，不能把会话"搬"到手机上（除非用 QR / passkey 这类会话转移机制，而 13.3.1 的安卓端并没有 QR 登录 UI——后面会讲）；
- 而且你的桌面端本来就已登录，再登一次没有意义。

所以要让**手机**拿到会话，只能让手机上的客户端在握手时"看起来不是官方移动端"。

---

## 3. 方案对比：为什么最后选了改 APK

在动手之前，把能想到的路都列了一遍：

| 方案 | 可行性 | 结论 |
| --- | --- | --- |
| 直接付 1.49 美元 | 100% | 违背需求，放弃 |
| 换第三方客户端（Plus / Nicegram / Nagram） | 可行 | 用户明确要求"必须是官方客户端代码"，放弃 |
| 从桌面端读取短信验证码 | **不可行** | 短信只发到手机号，桌面端收不到；这是被用户亲自纠正过的错误假设 |
| 登录邮箱验证码（`auth.sentCodeTypeEmailCode`） | 理论可行 | 需要账号里已经设置过登录邮箱，属于"先有鸡还是先有蛋" |
| QR 码登录 | 理论可行 | 13.3.1 的 smali 里 `auth.exportLoginToken` 只出现在 TLRPC 定义中，没有任何 UI 调用点，等于要从零加功能 |
| Frida hook 返回值 | 不可行（且危险） | 服务端没发码，hook 出来的"成功"也是假的；实测还搞挂了系统 |
| Telethon 直接调 `auth.sendCode` | 部分可行 | 能连上，但 PC 出口 IP 已被限流；换 api_id 也有坑 |
| **改 APK 里的 api_id / api_hash** | **可行** | 最终方案 |

这里要强调一个思路上的分水岭：

> **"隐藏付费弹窗"和"绕过付费"是两件完全不同的事。**
>
> 前者只是改 UI，服务端仍然没有发码，你面对的是一个空的验证码输入框；
> 后者必须让服务端**真的把码发出来**，而唯一能影响服务端决策的，就是客户端上报的身份。

很多人第一反应是 Xposed/LSPosed 去 hook `y1()` 或者把 fragment 状态改掉，这在逻辑上是死路：跳过了收费页，下一步是"输入验证码"，可验证码从未产生。

---

## 4. 环境与工具链

这次的环境（记录一下，方便复现）：

- 手机：OnePlus PKG110，Android 16（SDK 36），已用 KernelSU 获取 root（`su -c id` 返回 `u:r:ksu:s0`）
- 目标：Telegram 官方安卓 13.3.1，versionCode 73461，minSdk 23 / targetSdk 36
- 安装形态：**三件套**（split APK）
  - `base.apk`（35 MB，**不含** `lib/`）
  - `split_config.arm64_v8a.apk`（13 MB，native so 都在这里）
  - `split_config.xxxhdpi.apk`（1.5 MB，高分屏资源）
- PC：Arch Linux，OpenJDK 27，apktool 2.9.3，jadx，Android SDK build-tools 36.0.0（`zipalign`、`apksigner`、`aapt2`），`keytool`

从设备上取原始包：

```bash
adb shell pm path org.telegram.messenger
# package:/data/app/~~xxxx==/org.telegram.messenger-yyyy==/base.apk
# package:/data/app/~~xxxx==/org.telegram.messenger-yyyy==/split_config.arm64_v8a.apk
# package:/data/app/~~xxxx==/org.telegram.messenger-yyyy==/split_config.xxxhdpi.apk

adb pull /data/app/~~xxxx==/org.telegram.messenger-yyyy==/base.apk              ./base.apk
adb pull /data/app/~~xxxx==/org.telegram.messenger-yyyy==/split_config.arm64_v8a.apk ./split_arm64.apk
adb pull /data/app/~~xxxx==/org.telegram.messenger-yyyy==/split_config.xxxhdpi.apk   ./split_xxxhdpi.apk
```

> 小提示：`base.apk` 里 `unzip -l base.apk | grep -c "lib/"` 的结果是 `0`。如果你的目标设备是 arm64，native 库在 `split_config.arm64_v8a.apk` 里。这决定了后面**三个包必须一起重签、一起安装**。

---

## 5. 拆包：apktool 与 jadx 各司其职

两个工具都要用，但用途完全不同：

```bash
# 1) apktool：产出可回编译的 smali + 资源
apktool d -f -o apkout base.apk

# 2) jadx：产出可读的 Java，仅用于"看懂逻辑"
jadx --no-res -j 8 -d jadx base.apk
```

区别在于：

- **apktool 的输出可以重新编译成 APK**（smali 是 dalvik 字节码的文本形式），所以**补丁必须打在 smali 上**；
- **jadx 的输出是给人看的 Java**，语法糖、泛型、lambda 都在，但**不能回编译**。

一个常见误区是"用 jadx 改完再编译回去"——做不到。jadx 只用来定位"这段逻辑在哪个类、大概长什么样"，然后去 apktool 的 smali 里找对应位置。

`apktool d` 跑完后目录结构大致是：

```text
apkout/
├── AndroidManifest.xml
├── apktool.yml
├── assets/          # 注意：多语言文案在 assets/localization_*.bin 里，不在 res/values
├── res/
├── smali/           # classes.dex
├── smali_classes2/  # classes2.dex
├── smali_classes3/  # classes3.dex
└── smali_classes4/  # classes4.dex
```

> 踩坑记录：想找"One-time SMS Fee"这句文案时，`res/values/strings.xml` 里只有 105 条字符串，根本没有这句。Telegram 的文案在 `assets/localization_*.bin`（自定义二进制格式）里。所以**别指望改字符串**，要改就改逻辑。

---

## 6. 定位 api_id：`BuildVars` 被混淆成了 `m2`

Telegram 开源代码里，客户端身份定义在 `TMessagesProj/src/main/java/org/telegram/messenger/BuildVars.java`：

```java
public static int APP_ID = BuildConfig.TG_APP_ID;
public static String APP_HASH = BuildConfig.TG_APP_HASH;
```

release 包经过 R8 混淆后，这个类变成了 `org.telegram.messenger.m2`，字段也变成了单字母。`smali/org/telegram/messenger/m2.smali` 的静态初始化块里可以看到：

```smali
const-string v0, "13.3.1"
sput-object v0, Lorg/telegram/messenger/m2;->c:Ljava/lang/String;   # 版本名

const/4 v0, 0x4
sput v0, Lorg/telegram/messenger/m2;->d:I                            # APP_ID = 4

const-string v0, "014b35b6184100b085b0d0572f9b5103"
sput-object v0, Lorg/telegram/messenger/m2;->e:Ljava/lang/String;    # APP_HASH

const-string v0, "AIzaSyDqt8P-7F7CPCseMkOiVRgb1LY8RN1bvH8"
sput-object v0, Lorg/telegram/messenger/m2;->f:Ljava/lang/String;    # Google API key

const-string v0, "https://play.google.com/store/apps/details?id=org.telegram.messenger"
sput-object v0, Lorg/telegram/messenger/m2;->g:Ljava/lang/String;    # Play 商店地址
```

怎么确认 `d` 就是 `APP_ID`、`e` 就是 `APP_HASH`？交叉引用即可：

```bash
# 谁在用 m2->d ?
grep -rn "messenger/m2;->d:I" smali*
# smali/org/telegram/tgnet/ConnectionsManager.smali
# smali_classes3/org/telegram/ui/af0.smali   ← LoginActivity
# ...

# 谁在用 m2->e ?
grep -rn "messenger/m2;->e:Ljava/lang/String;" smali*
# 同样出现在 af0.smali（登录）和 ConnectionsManager
```

再看 `af0.smali`（登录逻辑）里构造 `auth.sendCode` 的地方：

```smali
new-instance v0, Lorg/telegram/tgnet/TLRPC$TL_auth_sendCode;
invoke-direct {v0}, Lorg/telegram/tgnet/TLRPC$TL_auth_sendCode;-><init>()V

sget-object v4, Lorg/telegram/messenger/m2;->e:Ljava/lang/String;
iput-object v4, v0, Lorg/telegram/tgnet/TLRPC$TL_auth_sendCode;->api_hash:Ljava/lang/String;

sget v4, Lorg/telegram/messenger/m2;->d:I
iput v4, v0, Lorg/telegram/tgnet/TLRPC$TL_auth_sendCode;->api_id:I
```

到这一步就闭环了：**`m2.d` / `m2.e` 就是 `sendCode` 里上报的 api_id / api_hash**，改它们就等于换客户端身份。

---

## 7. 为什么"改 api_id"能生效：MTProto 的身份链路

把协议链路捋一遍，逻辑就很清楚：

1. 客户端建立 MTProto 连接后，第一个业务请求是 `initConnection`，里面带 `api_id`、`device_model`、`system_version`、`app_version`、`lang_code` 等元信息；
2. 之后的 `auth.sendCode` 又显式带 `api_id` + `api_hash`；
3. 服务端用 `api_id` 反查"这是哪个应用"，并校验 `api_hash` 是否配对；
4. 对于**官方移动端**的 api_id，若该手机号所在国家/运营商短信成本高，就返回 `auth.sentCodePaymentRequired`；
5. 对于**第三方** api_id，服务端不会返回这个构造器，而是按账号状态选择送码方式。

关键点：

- `api_id` 和 `api_hash` 是**成对**的，随便换一个 hash 服务端直接拒绝（`API_ID_INVALID` 一类错误）；
- api_id 不是秘密，它在每个客户端二进制里都能找到；`api_hash` 也只是"配对校验"，不是安全边界；
- 所以"换 api_id"不是伪造身份，而是**如实申报成另一个应用**——服务端据此选择对应的产品策略。

### 7.1 为什么不用官方的其他 id

- **api_id 4（官方安卓）**：会收到付费响应，正是要绕开的对象。
- **api_id 2040（官方桌面）**：非移动端官方 App，理论上不会收到付费响应；但它上报的是桌面端身份，且属于"官方"大类，服务端可能结合设备元信息做交叉判断；更现实的问题是它被大量第三方库使用，实测 `sendCode` 直接吃到 `ApiIdPublishedFloodError`（见第 9 节）。
- **api_id 94575（TDLib 示例）**：同上，`ApiIdPublishedFloodError`。

结论：**必须选一个"看起来像真实第三方客户端"的 id**，而不是那些被文档、教程抄烂了的公共 id。

---

## 8. 选哪个第三方 api_id

这次选的是 **Plus Messenger** 的：

```text
api_id   = 16623          (0x40EF)
api_hash = 8c9dbfe58437d1739540f5d53c72ae4b
```

备选（同样来自公开客户端的反编译结果）：

```text
Nagram    api_id = 11535358   api_hash = 33d372962fadb01df47e6ceed4e33cd6
```

几点注意事项：

1. **16623 要写成 `const/16`**。`const/4` 只能编码 4 位有符号立即数（-8 ~ 7），`16623` 塞不进去，必须用 16 位指令。
2. 这些 id 是"公开的"，服务端对它们的限流策略比私有 id 严，但比官方 id 宽松得多——实测 `16623` 能正常走完登录。
3. 第三方 id 可能因为滥用被封。真被封了，换下一个即可，所以**不要把 id 写死在教程里当成唯一答案**。
4. 用别人的 api_id 在服务条款上是灰色地带；本文只用于个人账号自救，不要分发、不要商用。

---

## 9. 走过的弯路（这部分比成功更值得记录）

### 9.1 Frida：两条路都是坑

最初的思路是 hook `auth.sendCode` 的响应，或者直接改返回值。实验过程：

- **Frida 17.15.3**：能 attach，但脚本里 `Java` 直接是 `undefined`。原因是 Frida 17 起内置 agent 不再自带 Java bridge（需要额外加载 `frida-java-bridge`），所以 `Java.perform` 根本跑不起来。
- **Frida 16.5.9**：这个版本 Java bridge 是内置的，但在这台机器上 **一 attach 就把 `system_server` 搞死**——`ps` 里出现僵尸 `[system_server]`，手机卡在开机动画，只能强制重启。

教训很直白：

- 新 ROM（ColorOS / Android 16）上跑老版本 Frida 风险极高；
- **不要在唯一一台日常机上做 Frida 实验**，至少先确认能进 recovery；
- 更根本的是：**就算 hook 成功也没用**，因为服务端没发码。

### 9.2 Telethon：能连上，但 IP 被限流

用 Telethon 直接在 PC 上调 `auth.sendCode`，想看看不同 api_id 的返回差异：

```text
[plus]    getConfig OK dc=2
[plus]    sendCode(bogus) EXC FloodWaitError: A wait of 23297 seconds is required
[nagram]  getConfig OK dc=2
[nagram]  sendCode(bogus) EXC FloodWaitError: A wait of 23292 seconds is required
[desktop] getConfig OK dc=2
[desktop] sendCode(bogus) EXC FloodWaitError: A wait of 23286 seconds is required
[tdlib]   getConfig OK dc=2
[tdlib]   sendCode(bogus) EXC ApiIdPublishedFloodError: This API id was published somewhere
```

几个结论：

- `help.getConfig` 不受限，可以随便调；`auth.sendCode` 按**手机号 + IP** 双重限流，一烧就是几小时到几天（23297 秒 ≈ 6.5 小时）；
- 用公共 api_id（4 / 94575）会直接吃 `ApiIdPublishedFloodError`；
- PC 的出口 IP 和手机的出口 IP 不是一回事（手机走 VPN），所以**在 PC 上被限流不代表手机上不行**，反之亦然；
- 这也解释了为什么后来在手机上能一次成功：手机侧的 `sendCode` 次数还没被烧掉。

### 9.3 那些"看起来可行"的替代路线

- **读桌面端的验证码**：不行。`sentCodeTypeSms` 的码只走短信；桌面端能收到的只有 `sentCodeTypeApp` 的码（服务消息）。
- **QR 登录**：13.3.1 的 dex 里 `TL_auth_exportLoginToken`、`TL_auth_acceptLoginToken`、`TL_auth_loginTokenSuccess` 都有类定义，但 `grep` 下来只有 `TLRPC` 里的声明，没有任何 Activity/Fragment 调用。也就是说这个版本**没有 QR 登录入口**，想用得自己写一整套 UI 和轮询逻辑。
- **邮箱验证码**：`auth.sentCodeTypeEmailCode` 和 `emailVerifyPurposeLoginSetup` 都存在，但前提是账号里已经绑定登录邮箱；而绑定邮箱本身需要先登录。

---

## 10. 打补丁：只改两行

目标文件：`apkout/smali/org/telegram/messenger/m2.smali`

修改前：

```smali
const/4 v0, 0x4

.line 19
sput v0, Lorg/telegram/messenger/m2;->d:I

.line 20
.line 21
const-string v0, "014b35b6184100b085b0d0572f9b5103"
```

修改后：

```smali
const/16 v0, 0x40ef

.line 19
sput v0, Lorg/telegram/messenger/m2;->d:I

.line 20
.line 21
const-string v0, "8c9dbfe58437d1739540f5d53c72ae4b"
```

细节说明：

- `const/4 v0, 0x4` → `const/16 v0, 0x40ef`：**指令宽度必须一起改**。`const/4` 的立即数是 4 位有符号（-8~7），`0x40ef = 16623` 超出范围，汇编器会报错；`const/16` 的范围是 -32768~32767，刚好装得下。
- `.line` 是调试信息，改不改都行，不影响执行。
- 只动静态初始化块，**不要**去动 `i` / `j` 这两个 boolean（它们控制的是"是否官方渠道"之类的 UI 分支，改了可能引发其他逻辑异常）。
- 同一个类里还有 Google API key、Play 商店链接等常量，**保持原样**，我们只想改身份，不想改别的行为。

### 10.1 怎么确认补丁真的进了包

回编译后直接查 dex 字符串：

```bash
unzip -p patched_base.apk classes.dex > /tmp/p.dex

strings -a /tmp/p.dex | grep -c "8c9dbfe58437d1739540f5d53c72ae4b"   # 期望 1
strings -a /tmp/p.dex | grep -c "014b35b6184100b085b0d0572f9b5103"   # 期望 0
```

如果第一条是 1、第二条是 0，说明补丁生效；如果还是 0/1，说明 apktool 编译的是旧目录，或者你改错了 `smali` 目录（比如改成了 `smali_classes3`）。

---

## 11. 重打包、对齐、签名

### 11.1 回编译

```bash
apktool b apkout -o patched_base.apk
```

`apktool b` 会重新生成 `classes.dex` 并打包资源。它会丢掉 `META-INF/androidx.*.version` 这类构建元数据文件，这是正常现象，不影响运行（我对比过重打包前后的 entry 列表，差异只有这些）。

### 11.2 对齐

```bash
zipalign -f -p 4 patched_base.apk al_base.apk
```

为什么必须先对齐再签名：

- `zipalign` 会把未压缩条目按 4 字节边界对齐，让 `mmap` 直接映射，减少内存占用；
- **签名会改变文件内容**，所以顺序必须是"先对齐 → 再签名"；
- `apksigner` 在签名时会保留已有的对齐（它按 zip 条目逐个处理），所以这个顺序是安全的；反过来先签名再 zipalign 会破坏 v2/v3 签名块。

### 11.3 签名

先生成一个临时密钥（只用于这次自用）：

```bash
keytool -genkeypair \
  -keystore patch.keystore -alias patch \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -storepass patchpass -keypass patchpass \
  -dname "CN=patch"
```

然后对**三个包都签**：

```bash
BT=/opt/android-sdk/build-tools/36.0.0

zipalign -f -p 4 split_arm64.apk   al_arm64.apk
zipalign -f -p 4 split_xxxhdpi.apk al_xxxhdpi.apk

for f in base arm64 xxxhdpi; do
  "$BT/apksigner" sign \
    --ks patch.keystore --ks-pass pass:patchpass --key-pass pass:patchpass \
    --min-sdk-version 24 \
    --out "s_$f.apk" "al_$f.apk"
done
```

为什么用 `apksigner` 而不是 `jarsigner`：

- `jarsigner` 只能做 v1（JAR）签名；Android 7+ 优先校验 v2，targetSdk 30+ 的设备对"只有 v1"的包会直接拒绝或降级校验；
- `apksigner` 会同时写 v1/v2/v3，兼容性最好。

为什么 **split 也要重签**：

- `install-multiple` 会校验 base 与所有 split 的**签名一致**；
- split 的 `AndroidManifest.xml` 里还带 `splitName` 和与 base 匹配的版本信息，签名不一致会报 `INSTALL_FAILED_INVALID_APK` 或 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`。

验证签名：

```bash
"$BT/apksigner" verify --print-certs s_base.apk | head -4
```

---

## 12. 安装

官方包和自签包签名不同，**不能覆盖安装**，必须先卸载：

```bash
adb uninstall org.telegram.messenger
```

如果被 Play Protect 的安装校验拦住，可以临时关掉（装完记得还原）：

```bash
adb shell settings put global verifier_verify_adb_installs 0
adb shell settings put global package_verifier_enable 0
```

安装三件套：

```bash
adb install-multiple -g s_base.apk s_arm64.apk s_xxxhdpi.apk
```

- `-g`：安装时直接授予所有运行时权限，省得进去一个个点；
- 三个文件**必须同一次命令**提交，缺一个会因 split 不完整而启动失败。

装完确认：

```bash
adb shell dumpsys package org.telegram.messenger | grep -E "versionName|versionCode"
# versionCode=73461 minSdk=23 targetSdk=36
# versionName=13.3.1
```

---

## 13. 登录：验证码为什么会出现在桌面

补丁装好后，流程变成这样：

1. 输入 `+86 1xx xxxx xxxx`，点"下一步"；
2. 客户端发 `auth.sendCode`，`api_id = 16623`（Plus Messenger）；
3. 服务端判定"第三方客户端"，**不返回** `auth.sentCodePaymentRequired`；
4. 服务端检查账号状态：该账号已有一个授权的桌面端会话；
5. 于是选择 `auth.sentCodeTypeApp`（`#3dbb5986`）——"验证码通过 Telegram 应用发送"；
6. 验证码以**服务消息**的形式，从官方服务号 `777000` 推送到所有已登录设备；
7. 桌面端弹出 `Login code: *****`，输入到手机上；
8. `auth.signIn` 成功；随后进入二步验证（该账号开了 Two-Step Verification），输入密码；
9. 登录完成。

用一张表对比两种送码方式：

| 送码类型 | 触发条件 | 码送到哪 | 是否产生短信费 |
| --- | --- | --- | --- |
| `auth.sentCodeTypeSms` | 无已登录会话 / 客户端不支持 App 码 | 手机短信 | 是（可能触发付费门） |
| `auth.sentCodeTypeApp` | 账号已有其他已登录会话 | 所有已登录设备的 777000 会话 | **否** |
| `auth.sentCodeTypeCall` | 用户主动请求语音 | 电话 | 是 |
| `auth.sentCodeTypeEmailCode` | 账号绑定了登录邮箱 | 邮箱 | 否 |
| `auth.sentCodeTypeFragment` | 特定地区 | Fragment 平台 | 否 |

所以"验证码发到桌面"不是我们黑进了桌面端，而是**服务端本来就会把 App 类型的码推给所有已登录会话**。我们做的只是让服务端愿意选这个类型。

### 13.1 关于二步验证

补丁**没有**、也不应该绕过 2FA。登录到 `auth.signIn` 之后，如果账号开了两步验证，客户端会要求输入密码（或邮箱验证码）。这次是正常输入密码通过的。

顺带一提：如果登录过程中官方客户端提示"设置登录邮箱"（`emailVerifyPurposeLoginSetup`），那是可选的账号找回手段，与本次绕过无关。

---

## 14. 善后：换回官方包，登录状态不丢

补丁包能用，但有两个现实问题：

1. **签名是自签的**，Play 商店无法更新（签名不匹配）；
2. 会话列表里的客户端名称由 api_id 映射，会显示成 Plus Messenger，而不是 Telegram Android。

所以最终目标是：**装回官方原版 APK，但保留已经登录的会话**。

会话的核心是 `/data/data/org.telegram.messenger/files/tgnet.dat`（MTProto 认证密钥）以及 `cache4.db` 等数据库。只要这个目录还在，App 一启动就是登录态。

### 14.1 关键操作：`pm uninstall -k`

`-k` 的含义是"卸载应用但保留数据目录"。但这里有个坑：

```bash
adb uninstall -k org.telegram.messenger
# The -k option uninstalls the application while retaining the data/cache.
# At the moment, there is no way to remove the remaining data.
# You will have to reinstall the application with the same signature, and fully uninstall it.
# If you truly wish to continue, execute 'adb shell cmd package uninstall -k'.
```

**`adb uninstall -k` 只是打印一段警告，什么都没做。** 真正要执行的是：

```bash
adb shell cmd package uninstall -k org.telegram.messenger
# Success
```

执行后：

- 包被卸载（`pm list packages` 里消失）；
- `/data/data/org.telegram.messenger` 原样保留（19 MB，`tgnet.dat` 还在）。

### 14.2 先备份，再动手

即使 `-k` 理论上安全，也要留后路。用 root 打三个 tar：

```bash
su -c 'cd /data/data            && tar -cf /data/local/tmp/tg_data_backup.tar org.telegram.messenger'
su -c 'cd /data/user_de/0       && tar -cf /data/local/tmp/tg_de_backup.tar   org.telegram.messenger'
su -c 'cd /data/media/0/Android/data && tar -cf /data/local/tmp/tg_ext_backup.tar org.telegram.messenger'
```

三个目录分别对应：

| 路径 | 内容 | 丢了会怎样 |
| --- | --- | --- |
| `/data/data/<pkg>` | 数据库、`tgnet.dat`（认证密钥）、shared_prefs | **登录态丢失**，需要重新登录 |
| `/data/user_de/0/<pkg>` | 设备加密存储（DE）下的小文件 | 部分设置丢失 |
| `/data/media/0/Android/data/<pkg>` | 外部存储里的缓存/媒体 | 媒体缓存需重新下载，聊天记录不受影响 |

### 14.3 装回官方包

```bash
adb install-multiple -g base.apk split_arm64.apk split_xxxhdpi.apk
```

然后验证四件事：

```bash
# 1) 签名回到官方
adb shell "su -c 'ls -d /data/app/*/org.telegram.messenger*/base.apk'"
adb pull <上面那个路径> check_base.apk
apksigner verify --print-certs check_base.apk | grep "Signer #1 certificate DN"
# CN=Nikolay Kudashov, OU=VK, O=VK, L=Saint-Petersburg

# 2) uid 没变
adb shell "su -c 'ls -ldn /data/data/org.telegram.messenger'"
# drwx------ 8 10528 10528 ...   ← 和卸载前一致

# 3) 数据还在
adb shell "su -c 'du -sh /data/data/org.telegram.messenger; ls /data/data/org.telegram.messenger/files | grep -E \"tgnet|cache4\"'"
# 19M ... tgnet.dat cache4.db cache4.db-shm cache4.db-wal

# 4) SELinux 上下文没变
adb shell "su -c 'ls -ldZ /data/data/org.telegram.messenger'"
# u:object_r:app_data_file:s0:c16,c258,c512,c768
```

启动 App，**直接进聊天列表**，没有验证码、没有二步验证——因为认证密钥还在。

### 14.4 为什么 uid 和 SELinux 上下文这么重要

Android 的应用数据目录不是普通的 `chmod 700`：

- 目录 owner 是应用的 **uid**（这里是 `10528`，即 `u0_a528`）；
- SELinux 标签是 `u:object_r:app_data_file:s0:c<uid 派生的 MLS 类别>`，类别由 `seapp_contexts` 根据 uid 计算。

如果重装后 uid 变了，就会出现"文件在、但 App 读不了"的情况，表现为启动后要求重新登录甚至崩溃。这时需要：

```bash
su -c 'chown -R <新uid>:<新uid> /data/data/org.telegram.messenger'
su -c 'restorecon -R /data/data/org.telegram.messenger'
```

但**手动 `cp`/`tar` 恢复文件**比 `-k` 麻烦得多：新创建的文件必须落在已存在且标签正确的目录里，才能继承正确的上下文；如果直接 `tar -x` 到一个新建目录，标签可能是错的。

所以 `-k` 是更稳的路径：**目录没被删除，标签和属主天然保留**，重装时 `installd` 只是把内容继续交给新包使用。

> 实测这次 uid 恰好没变（10528 → 10528），因为卸载后紧接着安装，系统复用了刚释放的 uid。但这**不是保证**，所以第 14.3 节的四项检查一个都不能省。

---

## 15. 最终状态与代价

| 项目 | 状态 |
| --- | --- |
| 安装包 | 官方原签（`CN=Nikolay Kudashov, OU=VK`），versionCode 73461 / 13.3.1 |
| 登录状态 | 保留，启动直接进聊天列表 |
| Play 商店更新 | 恢复正常 |
| 会话列表显示 | 换回官方包后，客户端会在下一次上报时刷新为 Telegram Android 13.3.1 |
| 再次全新登录 | **仍会遇到 1.49 美元收费门**（官方 api_id 4），届时需重新装补丁包 |

所以要保留这些文件：

- `s_base.apk` / `s_arm64.apk` / `s_xxxhdpi.apk`（补丁三件套）
- `patch.keystore`（签名密钥，升级补丁包时要一致）
- `base.apk` / `split_arm64.apk` / `split_xxxhdpi.apk`（官方原件）
- `/data/local/tmp/tg_*_backup.tar`（数据备份，确认稳定后可删）

---

## 16. 风险与边界

必须写清楚，避免误导：

1. **只对自己的账号用**。这不是"破解别人账号"的技术，前提是你拥有该手机号和账号的控制权（包括 2FA）。
2. **使用第三方 api_id 属于服务条款灰色地带**。服务端可能对公开 id 限流、封禁，甚至在极端情况下对账号做风控。本文不保证长期有效。
3. **不要分发修改版安装包**。自签包一旦流传，签名密钥就泄露，且可能被用于钓鱼。
4. **签名改变会影响 Google Play 相关功能**。修改版不是 Play 安装的，应用内购买（Premium、礼物、Stars）会因签名校验失败而不可用。
5. **换回官方包后不要忘了还原系统开关**：

   ```bash
   adb shell settings put global verifier_verify_adb_installs 1
   adb shell settings put global package_verifier_enable 1
   ```

6. **备份是底线**。`pm uninstall -k` 虽然稳，但一旦安装失败或数据被清，只有 tar 能救你。

---

## 17. 故障排查对照表

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | 签名与已安装包不一致 | 先 `adb uninstall`，再装 |
| `INSTALL_FAILED_INVALID_APK` / split 相关错误 | 三件套版本或签名不一致 | 三个包用同一密钥重签、同一次 `install-multiple` |
| 装完启动即闪退 | smali 改错（指令宽度、寄存器） | 从干净的 `apkout` 重来，只改那两行 |
| 登录仍弹 1.49 美元 | 补丁没进包 | 用 `strings` 查 dex 里的新 hash |
| `adb uninstall -k` 没反应 | adb 子命令拒绝执行 | 改用 `adb shell cmd package uninstall -k` |
| 换回官方包后要求重新登录 | 数据目录被清 / uid 变化 | 用 tar 备份恢复，`chown` + `restorecon` |
| `ApiIdPublishedFloodError` | api_id 是公开的、被滥用 | 换一个第三方 api_id |
| `FLOOD_WAIT_X` | `sendCode` 按手机号/IP 限流 | 停止尝试，等待倒计时结束 |
| Frida attach 后系统卡死 | 版本与 ROM 不兼容（实测 16.5.9 打死 system_server） | 不要在主力机上折腾，或换设备 |

---

## 18. 命令速查

把整个流程压缩成一段可直接照抄的脚本（路径按需替换）：

```bash
#!/usr/bin/env bash
set -euo pipefail

BT=/opt/android-sdk/build-tools/36.0.0
PKG=org.telegram.messenger

# ---------- 1. 取包 ----------
adb shell pm path $PKG
# 手动 adb pull 出 base.apk / split_config.arm64_v8a.apk / split_config.xxxhdpi.apk

# ---------- 2. 拆包 ----------
apktool d -f -o apkout base.apk
jadx --no-res -j 8 -d jadx base.apk

# ---------- 3. 打补丁 ----------
F=apkout/smali/org/telegram/messenger/m2.smali
sed -i 's|const/4 v0, 0x4|const/16 v0, 0x40ef|' "$F"
sed -i 's|014b35b6184100b085b0d0572f9b5103|8c9dbfe58437d1739540f5d53c72ae4b|' "$F"

# ---------- 4. 回编译 ----------
apktool b apkout -o patched_base.apk

# ---------- 5. 对齐 + 签名 ----------
keytool -genkeypair -keystore patch.keystore -alias patch \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -storepass patchpass -keypass patchpass -dname "CN=patch"

zipalign -f -p 4 patched_base.apk   al_base.apk
zipalign -f -p 4 split_arm64.apk    al_arm64.apk
zipalign -f -p 4 split_xxxhdpi.apk  al_xxxhdpi.apk

for f in base arm64 xxxhdpi; do
  "$BT/apksigner" sign --ks patch.keystore \
    --ks-pass pass:patchpass --key-pass pass:patchpass \
    --min-sdk-version 24 --out "s_$f.apk" "al_$f.apk"
done

# ---------- 6. 安装 ----------
adb uninstall $PKG || true
adb install-multiple -g s_base.apk s_arm64.apk s_xxxhdpi.apk

# ---------- 7. 登录（在手机上操作，验证码去桌面看） ----------

# ---------- 8. 换回官方包，保留会话 ----------
adb shell "su -c 'am force-stop $PKG'"
adb shell "su -c 'cd /data/data && tar -cf /data/local/tmp/tg_data_backup.tar $PKG'"
adb shell "cmd package uninstall -k $PKG"
adb install-multiple -g base.apk split_arm64.apk split_xxxhdpi.apk

# ---------- 9. 验收 ----------
adb shell dumpsys package $PKG | grep -E "versionName|versionCode"
adb shell "su -c 'ls -ldnZ /data/data/$PKG'"
adb shell "su -c 'du -sh /data/data/$PKG'"
```

---

## 19. 方法论总结

回头看，这次真正起作用的不是"逆向技巧"，而是几个判断：

1. **先读协议文档，再动二进制。** 答案就在官方文档的一句话里："这个响应只发给官方 App"。如果一上来就 Frida/Xposed，会在"没有验证码"这个死胡同里绕很久。
2. **区分"客户端身份"和"账号状态"。** 付费门是身份策略，不是账号风控；所以改的是 api_id，不是手机号、不是 IP、不是设备指纹。
3. **最小改动原则。** 两行常量，不碰资源、不碰 UI、不碰业务逻辑。改动面越小，回滚越容易，也越不容易引入新问题。
4. **每一层都要有验证手段。** dex 字符串验证补丁、`apksigner verify` 验证签名、`dumpsys package` 验证版本、`ls -ldnZ` 验证 uid 与 SELinux 上下文。
5. **永远留回滚路径。** 官方原包、补丁包、签名密钥、数据 tar，四样东西齐全，才敢在主力机上动手。
6. **把环境还原干净。** 临时关掉的 Play Protect 校验、临时推到 `/data/local/tmp` 的 frida-server，用完都清掉——尤其是那个会搞死 `system_server` 的版本。

最后再重复一次边界：这套流程解决的是"**我自己的账号在我自己的手机上登录时被要求付费**"的问题，用的是官方文档明确描述的第三方登录路径，没有伪造支付、没有冒用他人身份。把它当成一次"读文档 + 改二进制 + 可回滚验证"的工程练习，比当成"白嫖教程"更有价值。
