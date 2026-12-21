> [!CAUTION]
> Weneed is unstable. Do not deploy it to production. Use at your own risk.\
> Weneed 目前不稳定，请勿将其部署到生产环境，使用风险自负。

<h1 align="left">
  <a href="https://copr.fedorainfracloud.org/coprs/repobot/weneed-core">
    <img align="right" width="40" height="40" alt="fedora-copr-icon" src="https://github.com/user-attachments/assets/89b0cfd3-69bf-4a28-8d31-47af3d031f01" />
  </a>
  <b>Weneed</b><br>
  <a href="https://github.com/autorepobot/weneed-core/">
  </a>
</h1>

<div align="center">

<h3>A Rust-native networking core for modern systems.</h3>

Safety · Portability · Reliability

<a href="https://www.rust-lang.org/">
  <img src="https://img.shields.io/badge/Rust_1.100.1-5162D7?style=flat" alt="Rust">
</a>
<a href="Cargo.toml">
  <img src="https://img.shields.io/badge/Edition_2024-358451?style=flat" alt="Edition">
</a>
<a href="LICENSE">
  <img src="https://img.shields.io/badge/BSD--3--Clause-B13F5B?style=flat" alt="License">
</a>

</div>

---

## Supported Platforms / 支持平台

| Platform / 平台 | x64 | x86 | arm64 | riscv64 | ppc64le | arm32 | loong64 | s390x |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Windows | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | - | - | - | - | - |
| Linux | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> |
| FreeBSD | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | - | - | - |
| macOS | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | - | <img width="17" height="17" alt="ture" src="https://github.com/user-attachments/assets/5cac70e0-11f6-48ec-9b18-c649480a0b99" /> | - | - | - | - | - |

---

## Fedora Copr

This repository is available on Fedora Copr, supporting Fedora Linux, Red Hat Enterprise Linux, Rocky Linux, and AlmaLinux.

本仓库已经接入 Fedora Copr 仓库，支持 Fedora Linux、Red Hat Enterprise Linux、Rocky Linux、AlmaLinux。

https://copr.fedorainfracloud.org/coprs/repobot/weneed-core/

---

## Platform Support / 平台支持

Official support for new platforms in this repository requires the following:\
新平台纳入本仓库官方支持范围须满足以下要求：

```text
1. Testing via GitHub Actions, QEMU, or official system emulators.
   支持通过 GitHub Actions、QEMU 或官方系统模拟器进行测试。

2. Publicly available and independently reproducible native test environments.
   SDK availability alone is insufficient.
   原生测试环境须公开可获取，且能够独立复现。
   仅提供 SDK 不满足要求。

3. Native test environments must be globally accessible without regional restrictions.
   原生测试环境须面向全球开放，不得存在国家或地区访问限制。

4. Testing on the target system or its official testing environment.
   Substitute systems and compatibility layers are not accepted.
   测试须基于目标系统本身或其官方测试环境，
   不接受替代系统或兼容层。

5. At least two long-term maintainers per operating system.
   每个操作系统至少应有两名长期维护人员。
```

---

<h1 align="left">
  <a href="https://fedoraproject.org/">
    <img align="right" width="141" height="40" alt="fedora-copr-icon" src="https://github.com/user-attachments/assets/f8598926-d682-4baa-a8f0-2b1c99c554bb" />
  </a>
  <b>Weneed</b>
  <sub><sup>Recommended Platform</sup></sub>
</h1>
