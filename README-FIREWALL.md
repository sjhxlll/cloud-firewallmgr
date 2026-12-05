# 聚合防火墙管理系统（cloud-firewallmgr）

基于 [彩虹聚合DNS管理系统（dnsmgr）](https://github.com/netcccyun/dnsmgr) 的 ThinkPHP 架构改造而来，用于在**单一网站内**通过 **AccessKey/SecretKey（AK/SK）** 管理多家云厂商的**安全组（防火墙）规则**，免去登录各家云厂商网页控制台（免密/免网页登录）即可增删防火墙规则。

> 说明：本项目复用 dnsmgr 的登录鉴权、中间件、布局与三套云厂商 AK/SK 签名客户端（`app/lib/client/*`），在其上新增了一个与「域名解析」平行的「防火墙」模块。

## 已支持的云厂商

| 厂商 | 产品 | AK/SK 字段 | 接入点 | 策略/优先级 |
| --- | --- | --- | --- | --- |
| 阿里云 | ECS 安全组 | AccessKeyId / AccessKeySecret | `ecs.aliyuncs.com` | 支持 允许/拒绝、优先级 |
| 腾讯云 | VPC 安全组 | SecretId / SecretKey | `vpc.tencentcloudapi.com` | 支持 允许/拒绝 |
| 华为云 | VPC 安全组 | AccessKeyId / SecretAccessKey + 项目ID | `vpc.{region}.myhuaweicloud.com` | 仅放行（华为安全组规则不支持 deny） |

## 功能特性

- 多平台安全组统一管理：单一后台查看/新建/删除 阿里云、腾讯云、华为云 的安全组；
- 安全组规则管理：查看、添加、删除 入方向 / 出方向 规则，支持协议（TCP/UDP/ICMP/ALL）、端口、网段(CIDR)、策略、优先级、描述；
- 地域（Region）下拉选择，内置三家云厂商常用地域列表；
- AK/SK 有效性校验：添加账户时即时验证密钥是否可用；
- 复用 dnsmgr 的多用户、登录、代理服务器、操作日志等基础设施。

## 目录结构（新增文件）

```
app/lib/FirewallInterface.php          # 防火墙接口抽象
app/lib/FirewallHelper.php             # 配置元数据 + 地域列表 + getModel()
app/lib/firewall/aliyun.php            # 阿里云 ECS 安全组实现
app/lib/firewall/tencent.php           # 腾讯云 VPC 安全组实现
app/lib/firewall/huawei.php            # 华为云 VPC 安全组实现
app/controller/Firewall.php            # 控制器（账户/安全组/规则）
app/view/firewall/account.html         # 防火墙账户列表页
app/view/firewall/account_add.html     # 防火墙账户添加/编辑页
app/view/firewall/group.html           # 安全组列表页
app/view/firewall/rule.html            # 安全组规则管理页
```

修改文件：`route/app.php`（新增路由）、`app/view/common/layout.html`（新增「防火墙」菜单）、`app/sql/install.sql` / `app/sql/update.sql`（新增 `*_firewall_account` 表）、`config/app.php`（版本号）。

## 部署方式

与 dnsmgr 完全一致（PHP 8.2+ / MySQL 或 SQLite）：

1. 网站运行目录设为 `public`，伪静态设为 ThinkPHP；
2. 若使用源码包，执行 `composer install --no-dev`；
3. 访问网站自动进入安装页面，完成安装（会创建 `*_firewall_account` 表）；
4. 登录后左侧菜单出现「防火墙」→「安全组管理 / 防火墙账户」。

> 从旧版 dnsmgr 升级：覆盖代码后，首次访问首页会自动执行 `update.sql` 建表（`dbversion` 已由 1049 提升至 1050）。

## 使用步骤

1. 进入「防火墙 → 防火墙账户」，点击「添加」，选择平台并填写 AK/SK（华为云还需填写**项目ID**），系统会即时校验密钥；
2. 进入「防火墙 → 安全组管理」，选择云账户与地域，即可看到该地域下的安全组；
3. 点击安全组的「规则」，查看入/出方向规则，并可通过顶部表单添加规则、逐条删除规则。

## 各厂商 AK/SK 与权限准备

### 阿里云
- 在 RAM 控制台创建用户，勾选「OpenAPI 调用访问」，获取 AccessKeyId / AccessKeySecret；
- 建议授权策略 `AliyunECSFullAccess`（或至少 `ecs:DescribeSecurityGroups`、`ecs:DescribeSecurityGroupAttribute`、`ecs:AuthorizeSecurityGroup`、`ecs:RevokeSecurityGroup`、`ecs:CreateSecurityGroup`、`ecs:DeleteSecurityGroup`）。

### 腾讯云
- 在访问管理（CAM）创建子用户/API 密钥，获取 SecretId / SecretKey；
- 建议授权策略 `QcloudVPCFullAccess`（安全组属于 VPC 产品）。

### 华为云
- 在「我的凭证 → 访问密钥」创建 AK/SK；
- **项目ID**：在「我的凭证 → 项目列表」中选择目标地域，复制对应的项目ID。华为云的项目ID是按地域区分的，如需管理多个地域，请分别添加多个账户（每个账户对应一个地域的项目ID）；
- 建议授权 `VPC FullAccess`（或至少 `vpc:securityGroups:*`、`vpc:securityGroupRules:*`）。

## 端口与协议填写说明

- 端口：`22`（单端口）、`22-80`（连续范围）、`1-65535`（全部端口），留空表示全部端口；
- 协议：TCP / UDP / ICMP / 全部；
- 网段：如 `0.0.0.0/0`（IPv4 CIDR）；
- 华为云规则仅支持「放行」，且 ICMP 默认放行全部类型/代码。

## 安全提示

- AK/SK 明文保存在本地数据库中，请务必妥善保管数据库，且仅授予**最小权限**（建议专用 RAM 用户，勿使用主账号 AK/SK）；
- 防火墙为敏感功能，本模块当前仅限**管理员（level=2）**使用；
- 请勿将本系统暴露在公网而不加访问控制。

## 免责声明

本项目仅供学习与合法运维使用。增删安全组规则可能影响服务器网络可达性，操作前请确认风险；因误操作导致的服务不可达、数据丢失等问题，作者不承担任何责任。
