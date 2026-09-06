# oldxr

oldxr 是兼容 XrayR 0.9.0 配置与 V2Board 1.6.0 的单一 Go 二进制服务。

## 安装或升级

```bash
bash <(curl -Ls https://raw.githubusercontent.com/statusX7/oldxr/v1.1.0/install.sh) 1.1.0
```

该独立入口用于全新安装，以及从官方 XrayR v0.9.0 和现有 oldxr 升级。已有 `config.yml`、自定义 route/outbound/inbound、DNS、rulelist 和证书文件会原样保留；启动验证失败时自动回滚。完整 0–13 管理菜单保持不变。

提供 Go 1.27.0 构建的 Linux amd64、arm64 资产与 SHA256 校验文件。amd64 使用 GOAMD64=v1；arm64 为交叉构建，未完成实机稳定性验证。

## 兼容范围

- V2Board 1.6.0 legacy API
- XrayR 0.9.0 `config.yml`
- VMess、Shadowsocks、TCP、UDP
- traffic accounting、SpeedLimit、DeviceLimit、online IP 与 rule

## License

[Mozilla Public License Version 2.0](LICENSE)
