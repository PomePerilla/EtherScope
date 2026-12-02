# Packet Meridian 品牌规范

产品名称使用 **Packet Meridian**。简体中文用途为「网络报文分析」，繁体为「網路封包分析」，英文为 *Network packet analysis*。主窗口用产品名识别应用，安装入口、关于页与文档补充用途和版本。

## 标志

原创图形由开口的横向帧和独立的字段定位点组成。32×32 网格内，帧边界占 x=4–28、y=8–24，定位点占 x=18–22、y=14–18。标志四周保留至少 2px，定位点与帧保持分离。填充图形采用从左下到右上的蓝色渐变。

| 用途 | 帧渐变 | 定位点 |
| --- | --- | --- |
| 浅色页面 | Blue 60 `#0f62fe` → Blue 50 `#4589ff` | Blue 90 `#001d6c` |
| 深色页面 | Blue 50 `#4589ff` → Blue 40 `#78a9ff` | Gray 10 `#f4f4f4` |
| 单色资源 | Gray 100 或 Gray 10 | 与帧同色 |

横向组合使用 IBM Plex Sans Semibold，图形与字标间隔 8px，组合元素水平对齐。标题栏采用深底标志。系统图标用 Gray 100 方形底和深底图形。ICO 含 16、20、24、32、48、64、128、256px，便于 Windows 按目标尺寸选取。

## 界面与来源

Carbon White 和 Gray 100 用于内容区，UI Shell 使用 Gray 100。按钮、选择器、对话框、页签、通知及虚拟报文表使用 Carbon 组件及主题令牌。数字、地址、时间和字节使用 IBM Plex Mono。

SVG 字标可编辑。重新生成图形、位图和 ICO 可运行 `python scripts/make-packet-meridian-icons.py`。随包提供 IBM Plex 的 SIL OFL 和 Carbon 的 Apache 2.0 许可证。

[IBM 应用图标设计](https://www.ibm.com/design/language/iconography/app-icons/design/) · [应用图标用法](https://www.ibm.com/design/language/iconography/app-icons/usage/) · [Carbon 主题](https://www.carbondesignsystem.com/building-blocks/foundations/themes/overview)
