# RuoYi 漏洞综合检测与利用工具

仅用于**授权的安全测试**与漏洞验证，禁止用于未授权渗透。

## 功能

| 模块         | 说明 |
|--------------|------|
| 指纹识别     | 识别 RuoYi（/login、/captchaImage） |
| 弱口令       | admin/123456、ruoyi/admin、druid/druid 等 |
| Shiro        | RememberMe 默认密钥反序列化风险 |
| 任意文件下载 | /common/download/resource 路径穿越 |
| SQL 注入     | /system/dept/edit 等（如 CVE-2023-49371） |
| 定时任务 RCE | /monitor/job/add 可写导致 invokeTarget 可控 |
| 敏感信息泄露 | 登录页明文、Druid 控制台等 |

## 安装

```bash
pip install -r requirements.txt
```

无 `requests` 时也可运行（使用标准库 urllib），但建议安装以支持 Session 与重试。

## 使用

### 图形界面（推荐）

```bash
python ruoyi_scanner_gui.py
```

在界面中填写 **目标网址**、**版本号**（可选，如 4.5.1、4.7.6）、超时时间等，点击「开始检测」即可。支持导出 JSON 报告。

### 命令行

```bash
# 对目标做全量检测
python ruoyi_vuln_scanner.py -u http://192.168.1.100:8080

# 指定超时并输出 JSON 报告
python ruoyi_vuln_scanner.py -u http://target.com -t 20 -o report.json

# 仅做不依赖登录的检测
python ruoyi_vuln_scanner.py -u http://target.com --skip-auth
```

## 参数

- `-u, --url`：目标 URL（必填）
- `-t, --timeout`：请求超时秒数，默认 15
- `--skip-auth`：跳过需要登录的检测项
- `-o, --output`：将结果写入 JSON 文件

## 免责声明

请在获得书面授权的前提下使用本工具，不得对未授权目标进行测试。
