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

## Rootless Manual

If you want to run iSulad with a non-root user, please refer to [rootless](rootless.md).

## isula search Manual

If you want to use isula search, please refer to [isula_search](isula_search.md).

## Supplementary groups on upgrade

When resolving a user at container start or during `isula exec`, iSulad keeps the primary group and explicitly requested groups. It skips implicit memberships from the image when there is no effective user namespace mapping or when the root filesystem resolves to the host root.

iSulad uses the mappings saved in the container's OCI configuration. Changes to daemon defaults do not alter group resolution for existing containers. With a mapping, iSulad only inherits memberships from the image's `/etc/group` within the container GID range. Specifying `user:group` continues to select the explicit primary group and skips implicit memberships.

Before upgrading, check whether applications rely on image groups to access shared directories. For example, if an application needs GID 42, specify `--group-add 42` at container creation or list it in the Pod's `securityContext.supplementalGroups`. Check that the GID is available in the container, then verify `id` and directory access as the application user after upgrading.

Existing containers also use these rules when restarted after an upgrade. To add an explicit group, preserve persistent data and recreate the container with `--group-add`. For Kubernetes, update the Pod template and replace the affected Pods.

When neither the exec request nor the container specifies a user, non-LCR runtimes use the identity saved at startup, falling back to UID 0 resolution if the saved process lacks a user. LCR handles its own default user. When either specifies a user, all runtimes including LCR require a readable OCI configuration to resolve group mappings.

iSulad reads `/etc/group` only to resolve an explicit primary group, process additional groups, or look up mapped memberships for a known user. If the file is missing, numeric groups such as `app:88` and `--group-add 55` still work. If a required lookup fails because the file cannot be opened or read, or exceeds the 10 MiB limit, container start or user resolution during exec fails even for numeric groups. The same limit applies to the space needed for one entry and its member pointers. Check file permissions and group sizes before upgrading.
