# Brain Wallet Generator
# 比特币脑钱包生成器

**Author:** @btcdage / @囤饼达

**Python Version:** V0.2.1

**HTML Version:** Fully Compatible with Python V0.2.1

**License:** MIT

---

## Introduction / 项目介绍

Brain Wallet Generator is a Bitcoin private key and address generation tool developed by @btcdage. It supports passphrase-based generation, SHA-256 iterative hashing, salt nesting, BIP39 mnemonic generation, private key derivation, and Bitcoin address generation.

The project provides two independent implementations:

1. **Python Version:** The original desktop application, developed with Python and Tkinter.
2. **Standalone HTML Version:** A single-file HTML application that runs directly in a modern web browser, without requiring Python, installation, a server, or an internet connection.

Both versions are designed to preserve the original V0.2.1 calculation rules.

脑钱包生成器是由 @btcdage 开发的比特币私钥及地址生成工具，支持脑口令计算、多轮 SHA-256 哈希、加盐套娃、BIP39 助记词生成、私钥派生及比特币地址生成。

项目提供两个独立版本：

1. **Python 版本：** 原始桌面应用程序，使用 Python 和 Tkinter 开发。
2. **独立 HTML 版本：** 单文件 HTML 应用程序，可直接通过现代浏览器运行，无需安装 Python、无需启动服务器，也无需联网。

两个版本均以保留原 V0.2.1 计算规则为目标。

## Project Versions / 项目版本

| Feature | Python Version | HTML Version |
|---|---|---|
| Desktop application | Yes | Browser-based |
| Independent execution | Requires Python environment or packaged executable | Single HTML file |
| Offline operation | Yes | Yes |
| Passphrase generation | Yes | Yes |
| Salt and iterative hashing | Yes | Yes |
| BIP39 mnemonic generation | Yes | Yes |
| Generate from mnemonic | Yes | Yes |
| Batch generation | Yes | Yes |
| WIF private key | Yes | Yes |
| Public key | Yes | Yes |
| P2PKH address | Yes | Yes |
| Bech32 address | Yes | Yes |
| QR code generation | No | Yes |
| Card-based result display | No | Yes |
| Individual copy | Limited | Yes |
| QR code image export | No | Yes |

## Getting Started / 开始使用

### 1. Python Version / Python 版本

The Python version can be started by running the original Python source code or using the packaged executable.

To run the source code, ensure that Python and the required dependencies are installed.

Python 版本可以通过运行原始 Python 源码或使用已经打包的可执行文件启动。

运行源码前，请确保系统已经安装 Python 和所需依赖。

### 2. Standalone HTML Version / 独立 HTML 版本

The HTML version is provided as a single file:

`BrainWalletGenerator_V0.2.1.html`

Simply download the HTML file and open it using a modern browser such as Google Chrome or Microsoft Edge.

No Python installation, server, external libraries, CDN, or internet connection is required.

The HTML application performs its calculations locally in the browser.

HTML 版本采用单文件形式提供：

`BrainWalletGenerator_V0.2.1.html`

下载文件后，使用 Google Chrome、Microsoft Edge 等现代浏览器直接打开即可。

无需安装 Python、无需启动服务器、无需在线加载第三方库，也无需互联网连接。

所有计算均在浏览器本地完成。

## Basic Operations / 基本操作

### Passphrase / 脑口令

Enter your brain passphrase in the Passphrase field.

在 Passphrase / 脑口令输入框中输入需要计算的脑口令。

### Salt / 加盐

Enter an optional salt string.

The salt is appended to the passphrase before each SHA-256 hashing operation.

输入可选的 Salt / 加盐字符串。

每次进行 SHA-256 哈希计算之前，程序都会将盐字符串追加到当前输入内容之后。

### Hash Times / 哈希次数

Set the number of SHA-256 iterations.

The supported range is 1–10000.

设置 SHA-256 哈希次数，支持 1–10000 次。

### Generate Count / 生成数量

Set the number of key groups to generate.

The supported range is 1–1000.

设置需要生成的密钥组数，支持 1–1000 组。

### Generate Brain Wallet / 开始计算

Click the Generate Brain Wallet button to start the calculation.

程序将依次显示：

- Hexadecimal Encoding / 字节化
- SHA-256 Hash / SHA-256 哈希
- BIP39 Mnemonic Words / BIP39 助记词
- Private Key / 私钥
- Public Key / 公钥
- P2PKH Address / P2PKH 地址
- Bech32 Private Key / Bech32 私钥格式
- Bech32 Address / Bech32 地址

## Advanced Features / 高级功能

### Salt and Hash Nesting / 加盐与哈希套娃

The program supports iterative SHA-256 hashing with salt appended during every iteration.

Each subsequent iteration uses the previous lowercase hexadecimal hash string as its input before appending the salt.

程序支持每一轮哈希均追加盐值的多轮 SHA-256 计算。

每一轮计算完成后，下一轮使用上一轮生成的小写十六进制哈希字符串作为输入，再追加盐值进行计算。

### Generate from Mnemonic / 根据助记词生成

You can manually enter an existing mnemonic phrase into the BIP39 Mnemonic Words field and generate the corresponding private key and Bitcoin addresses.

This feature is useful for reproducing previously generated results and managing individual brain-derived key groups.

可以在 BIP39 Mnemonic Words / 助记词输入框中手动输入已有助记词，重新生成对应的私钥及比特币地址。

该功能适用于复现已有计算结果，以及独立管理不同的高级脑派生密钥组。

**Important:** The mnemonic and private key derivation rules used by this project must be preserved. Do not assume that importing the mnemonic into an arbitrary standard BIP39 wallet will produce the same private key and address.

**注意：** 本项目使用特定的助记词及私钥派生规则。不能假定将助记词导入任意标准 BIP39 钱包，就一定能够得到相同的私钥和地址。

### Batch Generation / 批量生成

The program supports generating up to 1000 groups in one operation.

Each group contains five output items:

1. Private Key
2. Public Key
3. P2PKH Address
4. Bech32 Private Key
5. Bech32 Address

For additional groups, the original mnemonic is extended with an index in the format `[i]`, followed by SHA-256 hashing and mnemonic generation.

程序支持一次生成最多 1000 组结果。

每组包含五项：

1. 私钥
2. 公钥
3. P2PKH 地址
4. Bech32 私钥格式
5. Bech32 地址

后续组使用原始助记词拼接 `[i]` 序号，再通过 SHA-256 哈希和助记词生成规则独立计算。

### QR Codes / 二维码功能

The HTML version adds QR code functionality for all five output items in each group.

Features include:

- Individual QR code generation for each output item.
- QR code preview in a popup window.
- Previous and next item navigation.
- Private key QR code confirmation before display.
- Saving P2PKH and Bech32 address QR codes as PNG images.
- Automatic clearing of private key QR code content when the popup is closed or the browser tab becomes hidden.

HTML 版本新增每组五项数据的独立二维码功能。

主要功能：

- 每项数据均可单独生成二维码。
- 弹窗查看二维码。
- 支持上一项、下一项切换。
- 私钥二维码显示前需要确认。
- 支持将 P2PKH 和 Bech32 地址二维码保存为 PNG 图片。
- 关闭私钥二维码窗口或切换浏览器标签时，自动清除相应二维码内容。

**Security Notice:** Private key QR codes contain the complete private key. Anyone who obtains them may gain control of the corresponding Bitcoin funds. Never share or upload private key QR codes.

**安全提示：** 私钥二维码包含完整私钥。任何获得二维码的人都可能控制对应地址中的比特币资产。切勿分享或上传私钥二维码。

### Result Display / 结果展示

The HTML version provides two display modes:

**Card Mode / 卡片模式**
- Displays results in groups of five.
- Individual copy and QR code controls.
- Pagination with configurable page sizes.
- Jump directly to a specified group.

**Text Mode / 原始文本模式**
- Preserves the original five-line output format.
- Supports copying all generated results.

HTML 版本提供两种结果展示模式：

**卡片模式**
- 每五项组成一组。
- 每项支持独立复制和二维码查看。
- 支持分页，可设置每页显示数量。
- 支持直接跳转到指定组号。

**原始文本模式**
- 保留原版五行一组的输出格式。
- 支持一次性复制全部计算结果。

### Download This HTML / 下载当前程序

The HTML version includes a Download This Page button at the bottom of the application.

Clicking the button downloads a clean copy of the current HTML application.

The downloaded filename automatically follows the filename of the currently opened HTML file.

For example, if the current file is named `2.html`, the downloaded file will also be named `2.html`.

The downloaded copy does not include the current passphrase, salt, mnemonic, private keys, or generated results.

HTML 版本底部提供下载本页面 HTML 到本地功能。

点击后即可下载当前程序的干净副本。

下载文件名自动跟随当前打开的 HTML 文件名。

例如，当前文件名为 `2.html`，下载后的文件名也为 `2.html`。

下载的副本不会包含当前输入的脑口令、盐值、助记词、私钥或计算结果。

## Important Security Information / 重要安全说明

### Advanced Brain Wallet Method / 高级脑使用原则

This tool can generate Bitcoin keys from passphrases and mnemonic words. However, a simple one-dimensional passphrase should not be considered sufficient protection for valuable Bitcoin holdings.

Users are encouraged to develop their own advanced brain rules and carefully protect the complete set of information required to reproduce their private keys.

本工具可以根据脑口令和助记词生成比特币密钥，但简单的一维脑口令不应被视为保护大量比特币资产的充分安全措施。

建议使用者自行设计高级脑规则，并妥善保护能够重新生成私钥的完整信息。

### Private Information Protection / 私密信息保护

The following information must never be disclosed:

- Brain passphrase.
- Salt and advanced brain rules.
- BIP39 mnemonic words.
- Private keys.
- Private key QR codes.

上述信息均属于高度敏感的秘密材料，不应向任何人公开。

### Backup and Recovery / 备份与恢复

Users should carefully consider long-term recoverability, memory loss, physical backups, and inheritance arrangements.

Important information must be reproducible even if the original computer or software is no longer available.

建议充分考虑长期恢复、记忆遗忘、物理备份及资产继承问题。

即使原来的电脑或软件不再存在，也应确保能够按照既定规则重新生成密钥。

### Offline Operation / 离线运行

The standalone HTML version is designed to work offline and does not require an external server or online service.

However, offline operation does not guarantee absolute security. A compromised computer, malicious browser extension, operating system malware, screen capture, or clipboard monitoring may still expose sensitive information.

独立 HTML 版本支持完全离线运行，不依赖外部服务器或在线服务。

但离线运行不等于绝对安全。被感染的电脑、恶意浏览器扩展、操作系统恶意软件、屏幕截取以及剪贴板监控仍可能造成秘密信息泄露。

## Project Links / 项目链接

**Official Website / 官网**

https://btcdage.rf.gd/

**Mirror Website / 镜像网站**

https://btcdage2011.github.io/

**GitHub Repository / 开源仓库**

https://github.com/btcdage2000/BrainWalletGenerator

**Author / 作者**

@btcdage

@囤饼达

---

## License / 开源许可

This project is released under the MIT License.

本项目采用 MIT 开源许可证。
