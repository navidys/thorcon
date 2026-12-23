# thorcon
Thor Container Runtime (**thorcon**) is a minimal Linux container runtime written in Zig

## Development Environment

* Fedora latest
* Zig version >= 0.16

## Build

```cconsole
$ make build
```

## Usage

Lets try to run a container that executes sleep 30 with thorcon. You may need root permission.

1. prepare container bundle directory

```
$ mkdir -p /tmp/busybox01/rootfs
$ cd /tmp/busybox01
$ podman export $(podman create busybox) | tar -C rootfs -xvf -
$ cd $OLDPWD
```

2. prepare container config file

Copy sample [config.json](docs/config.json) under /tmp/busybox01/
Edit config.json and modify process section to run sleep 30
```
  "process": {
    ...
    "args": [
      "sleep", "30"
    ],

  ...
  }
```

3. run and start the container
```
./bin/thorcon -b /tmp/busybox01 cnt01
```

## License
Licensed under the [MIT License](https://github.com/navidys/thorcon/blob/main/LICENSE)
