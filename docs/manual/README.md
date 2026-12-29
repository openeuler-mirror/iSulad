[中文版入口](README_zh.md)

# User Manual

This user manual is made to assist users in using iSulad.

## Kubernetes integration

`iSulad` can be integrated with kubernetes through the CRI interface. For integrating with kubernetes, please refer to [k8s_integration](./docs/manual/k8s_integration.md).

## Devicemapper environmental preparation

Device Mapper is a kernel-based framework that underpins many advanced volume management technologies on Linux. For devicemapper environment preparation, please refer to [devicemapper_environmental_preparation_guide](./devicemapper_environmental_preparation.md).

## Native Network Manual

If you want to use native network in iSulad, please refer to [native_network](native_network.md).

## Setup Bridge Network for Container

If you want to Setup bridge network for Container, please refer to [setup_bridge_network](setup_bridge_network.md).

## Network files in an external root filesystem

For system containers with a writable external root filesystem, use a real directory for `/etc` and three distinct regular files for `hostname`, `hosts` and `resolv.conf`. The network configuration update rejects symbolic links even when the target is inside the root filesystem. Check existing root filesystems before upgrading.

The daemon must be able to read an existing `hostname` file to decide whether to preserve a custom name. If it cannot read the file, the update fails without overwriting it. An empty hostname file or a `localhost` placeholder requires write access for replacement. Missing files require permission to create them in `/etc`.

Both `hosts` and `resolv.conf` must be at most 10 MiB each before and after merging. The daemon skips existing host aliases and DNS entries. It leaves unchanged contents in place and still updates file ownership when user remapping is enabled.

If preparation fails, existing file contents and ownership are preserved. Newly created files may remain empty. Once updates begin, a write, ownership or close error can leave some files updated.

## Rootless Manual

If you want to run iSulad with a non-root user, please refer to [rootless](rootless.md).

## isula search Manual

If you want to use isula search, please refer to [isula_search](isula_search.md).
