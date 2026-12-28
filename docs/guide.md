# VaultTrim · 空间洞察 使用与权限说明

VaultTrim 是一款面向 **TerraMaster TOS 7** 与本机目录的**全程只读**存储体检工具，帮助用户快速找出 NAS 中占用空间最大的目录、文件类型、长期未修改的陈旧大文件，以及经 SHA-256 逐字节校验确认的精确重复文件。

## 三阶段精确查重原理

1. **第一阶段（体积分组）**：扫描授权目录，仅对体积相同且不小于阈值（默认 64 KiB）的常规文件进入下一阶段，跳过符号链接与非常规文件。
2. **第二阶段（首尾 4 KiB 快速指纹）**：对同体积候选文件计算首尾各 4 KiB 摘要，立刻排除内容不同的文件，大幅减少机械硬盘随机读取。
3. **第三阶段（全文件流式 SHA-256）**：仅对前两阶段一致的候选组计算完整 SHA-256，确保**零误报**，并计算每组可回收字节数。

## TOS 7 管理员权限配置

应用默认以**空目录清单**启动（不自动扫描任何共享文件夹）。管理员可在 `/usr/local/<appid>/depends/etc/roots.json` 配置允许读取的共享目录（dpkg conffile，升级保留）：

```json
[
  {"id": "media", "label": "影音库", "path": "/Volume1/Media"},
  {"id": "backups", "label": "历史备份", "path": "/Volume1/Backups"}
]
```

* 应用以专用非 root 账号运行（`vaulttrim` / `vaulttrim-arm64`），systemd 启用 `ProtectSystem=strict`。
* 仅监听 `/var/api/<appid>.sock`（权限 `0660`），**不开放任何 TCP 端口**。
* 所有接口均为只读分析与报告导出（CSV / JSON），**绝不提供删除或修改文件接口**，杜绝误删风险。
