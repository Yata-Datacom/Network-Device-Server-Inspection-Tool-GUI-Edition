# Security Policy / 安全政策

## Reporting a Vulnerability / 报告漏洞

Please do **not** report security vulnerabilities through public GitHub issues.

请**不要**通过公开 issue 报告安全漏洞。

Use GitHub's private vulnerability reporting instead: open the **Security** tab of this repository and click **Report a vulnerability**. This keeps details confidential until a fix is available.

请使用 GitHub 的私密漏洞报告功能：进入本仓库的 **Security** 标签页，点击 **Report a vulnerability**。在修复发布之前，细节将保持保密。

Please include:

- A description of the vulnerability and its impact / 漏洞描述与影响
- Steps to reproduce or a proof of concept / 复现步骤或概念验证
- Affected versions or commits / 受影响的版本或 commit

## Supported Versions / 支持的版本

Only the latest `main` branch receives security fixes.

只有最新的 `main` 分支会收到安全修复。

## Scope / 范围

This tool performs network operations (SSH, scanning, stress testing). Reports about third-party services, or about damage caused by using the tool against networks you are not authorized to test, are out of scope.

本工具执行网络操作（SSH、扫描、压力测试）。关于第三方服务的报告，或在你未被授权测试的网络上使用本工具造成的损害，不在受理范围内。