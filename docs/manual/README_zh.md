- [English version](README.md)

# 用户手册

本文用于指导iSulad社区开发者和使用者如何更好的使用iSulad。

## kubernetes集成

`iSulad`可以通过CRI接口与kubernetes集成，关于如何与kubernetes集成请参考[k8s_integration](k8s_integration_zh.md)。

## devicemapper的环境准备

Device Mapper 是一个基于内核的框架，它支持 Linux 上的许多高级卷管理技术。关于如何进行devicemapper的环境准备请参考[devicemapper_environmental_preparation_guide](./devicemapper_environmental_preparation_zh.md)。

## native network使用指南

关于如何在iSulad中使用本地网络请参考[native_network](native_network_zh.md)。

## 手动为容器添加bridge网络

关于如何在iSulad中手动为容器添加bridge网络请参考[setup_bridge_network](setup_bridge_network_zh.md)。

## rootless支持

关于如何以非root用户运行iSulad，详细参考[rootless](rootless_zh.md)。

## isula search使用指南

关于如何使用isula search请参考[isula_search](isula_search_zh.md)

## runc使用指南

关于如何在isulad中使用runc请参考[runc_config](runc_config_zh.md)

## GPU容器使用指南

关于如何在isulad中创建GPU容器，请参考[gpu_container](gpu_container_zh.md)

## 升级时检查容器用户的附加组

容器启动或执行 `isula exec` 时，如果容器未启用用户命名空间映射，iSulad 只保留主组及显式指定的附加组。根文件系统解析为宿主机根目录时也使用此规则。

iSulad 按容器已保存的 OCI 配置判断映射范围。更改守护进程的默认映射不会改变已有容器的组解析规则。未指定主组时，只自动继承镜像 `/etc/group` 中落在容器 GID 映射范围内的成员关系。指定 `用户:组` 时沿用显式主组。

升级前请检查应用是否依赖镜像附加组访问共享目录。例如，若应用需要 GID 42，在创建容器时使用 `--group-add 42`，或在 Pod 的 `securityContext.supplementalGroups` 中声明该组。确认所需 GID 在容器可用范围内，并在升级后以应用用户检查 `id` 及目录读写权限。

已有容器在升级后重新启动时也会按上述规则解析附加组。如需补充显式附加组，请保留持久化数据后使用 `--group-add` 重新创建容器。对于 Kubernetes 工作负载，请更新 Pod 模板并替换受影响的 Pod。

当 exec 请求和容器均未指定用户时，非 LCR 运行时沿用启动时保存的用户和组。若旧配置中进程缺少用户字段，则按 UID 0 重新解析。LCR 自行处理默认用户。只要请求或容器指定了用户，包括 LCR 在内的所有运行时都需要可读的 OCI 配置来解析组映射。

只有指定主组、配置附加组，或需要为已匹配用户查询映射范围内的组成员关系时，iSulad 才读取 `/etc/group`。文件缺失时仍支持 `app:88` 和 `--group-add 55` 等数字组。需要查询时，若文件无法打开、读取出错或超过 10 MiB，即使指定数字组，容器启动或 exec 用户解析也会失败。单条记录及其成员指针所需的缓冲区也以 10 MiB 为限。升级前请检查文件权限、文件大小及大型组记录。
