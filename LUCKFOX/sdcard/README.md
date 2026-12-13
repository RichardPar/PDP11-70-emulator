# SD card image for the Luckfox Pico Plus

![Luckfox Pico Plus](../images/luckfox-pico-plus.png)

`mk-sdcard.sh` builds a complete SD card image from source and writes it to
`out/luckfox-kek-sdcard.img`. It can also build the same system for the board's on-board
flash (see [On-board flash](#on-board-flash-instead-of-an-sd-card)). The image boots straight into kek running pdp11_os.
It contains:

- u-boot, the Linux 5.10 kernel and a Buildroot root file system, all built from the
  [Luckfox Pico SDK](https://github.com/LuckfoxTECH/luckfox-pico) (board config:
  SD card, Buildroot, RV1103 Luckfox Pico Plus).
- Extra kernel options from `kernel.config`: TUN/TAP, veth, bridge, macvlan,
  ipvlan, VXLAN, dummy and perf events. The stock Luckfox kernel has none of them.
- kek (turbo, -O3) in `/userdata/kek`, with the RL02 image you give it as
  `pdp11os.rl02`.
- `/etc/init.d/S99kek`, which starts kek at boot. The console is on TCP port
  2323. With `VXLAN_HOST` set, the DEUNA uses VXLAN to that DECnet peer and shares eth0 for IP.

The SDK builds in an Ubuntu 22.04 container, so the host needs only docker or podman:

    sudo apt-get install docker.io     # then add yourself to group "docker"; or install podman

## Build

    cd LUCKFOX/sdcard
    PDP11OS_IMG=/path/to/pdp11_os/build/rlroot.img VXLAN_HOST=<peer address> ./mk-sdcard.sh

- If there is no SDK at `SDK_DIR`, the script clones it first (about 5 GB).
  `SDK_DIR` defaults to `LUCKFOX/work/luckfox-pico`.
- The SDK is pinned to one commit (`SDK_REV`). The script stops if an existing
  checkout is at another commit.
- The patches in `patches/` are then applied to the SDK.
- The first build takes roughly an hour. Later builds are incremental.

| Setting | Default | |
|---|---|---|
| `PDP11OS_IMG` | (required) | RL02 disk image to boot |
| `MEDIUM` | sd_card | `spi_nand`: build for the on-board flash instead (see below) |
| `VXLAN_HOST` | (none) | address of the VXLAN peer (e.g. a cppdecnet node); not set = no DEUNA, so no network in pdp11_os |
| `VXLAN_PORT` / `VXLAN_VNI` | 4789 / 1 | |
| `NET_IF` | eth0 | host interface whose IP traffic the guest shares; empty = VXLAN only |
| `KEK_BIN` | built by the script | use an existing kek binary |
| `KERNEL_FRAGMENT` | | extra kernel config fragment, added after `kernel.config` |
| `SDK_DIR` | `LUCKFOX/work/luckfox-pico` | Luckfox SDK checkout |
| `SDK_REV` | pinned in the script | SDK commit (full id); empty = newest, or an existing checkout as it is |
| `ENGINE` | docker, else podman | container engine |
| `OUT` | `sdcard/out` | where the image is written |

Other commands:

    ./mk-sdcard.sh kernelconfig   # kernel menuconfig (in the container); then build again
    ./mk-sdcard.sh shell          # shell in the container, in the SDK directory
    ./mk-sdcard.sh clean          # ./build.sh clean

To change the kernel permanently, add `CONFIG_...` lines to `kernel.config`.

## Write and boot

    lsblk                                     # find the SD card, e.g. /dev/sdX
    sudo dd if=out/luckfox-kek-sdcard.img of=/dev/sdX bs=4M conv=fsync status=progress

- On first boot the root partition grows to fill the card.
- Eth0 gets its address over DHCP. Then kek starts. Its log is `/userdata/kek/kek.out`.
- The board has no MAC address of its own (u-boot picks a random one at every boot), so
  `/etc/init.d/S39ethaddr` sets a fixed one before DHCP: derived from the chip's serial
  number, so the same on every boot and after reflashing. To choose it yourself, put it in
  `/userdata/ethaddr` (e.g. `02:12:34:56:78:9a`).
- `telnet <board IP> 2323` gives the PDP-11 console.
- ssh and adb log in as root, password `luckfox`.

To change what kek runs, edit `/userdata/kek/kek.conf` (`KEK_ARGS`, `KEK_ENABLE`) and
`/userdata/kek/net.cmds`, then run `/etc/init.d/S99kek restart`.

## On-board flash instead of an SD card

The Pico Plus has 128 MB of SPI NAND flash, and boots from it whenever it holds a
boot loader: Luckfox ships it with their own Buildroot there, so a card is then
never looked at. Erasing the flash's boot loader did not make our board boot from
its 128 GB card either (it went to maskrom mode). So kek can go in the flash instead:

    MEDIUM=spi_nand PDP11OS_IMG=... VXLAN_HOST=... ./mk-sdcard.sh

This builds `out/luckfox-kek-spinand-update.img`, with the same system as the card
image. The flash partitions are the stock ones, except oem (Luckfox's camera apps,
about 17 MB used) is 22 MB instead of 30, and userdata is 18 MB instead of 6, so
that the 10 MB disk image fits. Switching `MEDIUM` cleans the SDK build first.

To write it, put the board in maskrom mode (hold BOOT while plugging in USB), then

    ../work/luckfox-pico/tools/linux/Linux_Upgrade_Tool/upgrade_tool uf out/luckfox-kek-spinand-update.img

(`upgrade_tool` lives in the SDK, so use your `SDK_DIR`.) This replaces Luckfox's
system in the flash: to keep it, save the partitions first, from the running board,
with `nanddump -f <file> /dev/mtdN` for each mtd in `/proc/mtd`.

Without an Ethernet cable kek waits 30 s for an address and then starts anyway; its
console is then reachable over USB: `adb forward tcp:2323 tcp:2323`, `telnet localhost 2323`.

## Patches to the SDK

To change the SDK's own files (device tree, drivers, u-boot), put a patch in `patches/`.
Every `patches/*.patch` is applied in name order, so number them: `0001-...patch`,
`0002-...patch`. Nothing is ever committed or pushed in the SDK.

To make one, edit the files in the SDK, then from this directory:

    SDK=../work/luckfox-pico                  # or your SDK_DIR
    git -C $SDK diff -- path/to/file > patches/0001-what-it-does.patch
    git -C $SDK apply -R "$PWD/patches/0001-what-it-does.patch"   # the script puts it back

If an earlier patch changes the same file, `git diff` shows that change too. Take it
out of the new patch.

The script keeps copies of the applied patches in `.kek-patches/` in the SDK. Running
it again applies nothing twice, and a patch you change or delete here is first taken
out of the SDK.

## How it hooks into the SDK

Apart from `patches/`, the script only adds files to the SDK.

- `project/cfg/BoardConfig_IPC/BoardConfig-SD_CARD-Buildroot-RV1103_Luckfox_Pico_Plus-KEK.mk`
  is a copy of the stock Pico Plus SD/Buildroot config plus:
  - `RK_KERNEL_DEFCONFIG_FRAGMENT=kek.config`
  - `RK_BOOTARGS_CMA_SIZE=1M`: the stock config reserves 24 MB of the 64 MB RAM for camera and video buffers
  - `overlay-kek` added to `RK_POST_OVERLAY`
  - `RK_PRE_BUILD_USERDATA_SCRIPT=kek-userdata-pre.sh`

  `.BoardConfig.mk` is symlinked to it, which does the same as `./build.sh lunch`.
- `sysdrv/source/kernel/arch/arm/configs/kek.config` holds the kernel options.
- `project/cfg/BoardConfig_IPC/overlay/overlay-kek/` holds the init script.
- `project/cfg/BoardConfig_IPC/kek-userdata/` holds the files that go into `/userdata/kek`.

The SDK's `./build.sh all` writes `output/image/sd_update.img`, and the script copies it to `out/`.
