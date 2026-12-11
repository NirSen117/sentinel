# Linux package workflow

Build the versioned Debian package on a Linux amd64 runner with `dpkg-dev` installed:

```bash
sudo apt install dpkg-dev
bash installers/linux/build_deb.sh
```

The expected output is `dist/sentinel_1.2.7_amd64.deb`. It installs the Python live engine, a native Tk desktop entry, and an optional systemd headless service. The package uses the target OS Python and apt-managed dependencies; it does not bundle a Windows executable or the multi-gigabyte CICIDS training matrices.

Install on a test host with:

```bash
sudo apt install ./dist/sentinel_1.2.7_amd64.deb
python3 -m sentinel --doctor
python3 -m sentinel --list-interfaces
```

To run the headless service, edit `/etc/sentinel/config.json` to select the interface and review module/rule settings, then run `sudo systemctl enable --now sentinel.service`. Follow structured event output with `sudo journalctl -u sentinel -f`. The service is not enabled by package installation. Live capture needs network monitoring authorization; the unit grants only `CAP_NET_RAW` and `CAP_NET_ADMIN` to its dedicated `sentinel` user.

Verify package installation and removal on Ubuntu 26.10 and Linux Mint 22.2 Zara before release. This source build script has not itself been run on those operating systems from the current Windows host.
