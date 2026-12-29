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

## 外部根文件系统中的网络配置

使用可写外部根文件系统的系统容器应将 `/etc` 设为实际目录，并为 `hostname`、`hosts` 和 `resolv.conf` 使用三个独立的普通文件。更新网络配置时会拒绝符号链接，即使目标位于容器根文件系统内。升级前请检查已有根文件系统的布局。

更新主机名时，守护进程需要读取已有的 `hostname` 文件，以判断是否保留自定义主机名。若文件不可读，即使具有写权限，更新也会失败并保留原内容。替换空文件或 `localhost` 占位主机名需要写权限。文件缺失时需要在 `/etc` 下创建文件的权限。

`hosts` 和 `resolv.conf` 在合并前后均不得超过 10 MiB。已有的主机别名和 DNS 条目不会重复添加。内容未变化的文件不会重写，启用用户映射时仍会更新文件属主。

若准备阶段失败，已有文件的内容和属主保持不变，新建的空文件可能保留。开始更新后，写入、修改属主或关闭文件失败时，已完成的修改不会回滚。

## rootless支持

关于如何以非root用户运行iSulad，详细参考[rootless](rootless_zh.md)。

## isula search使用指南

关于如何使用isula search请参考[isula_search](isula_search_zh.md)

## runc使用指南

关于如何在isulad中使用runc请参考[runc_config](runc_config_zh.md)

## GPU容器使用指南

关于如何在isulad中创建GPU容器，请参考[gpu_container](gpu_container_zh.md)