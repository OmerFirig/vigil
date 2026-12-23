#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A USB device that says it is a keyboard: told, and with new_keyboard=hold
# switched off until it is allowed. The device is made by the kernel's own
# USB gadget emulation.
source "$(dirname "$0")/lib.sh"
if ! modprobe -a dummy_hcd libcomposite usb_f_hid usbhid 2>/dev/null || ! modprobe hid_generic 2>/dev/null; then
    echo "SKIP: this kernel cannot emulate a USB device"
    pass
fi
G=/sys/kernel/config/usb_gadget/vt
mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config
plug() { # <serial>
    echo "$1" >$G/strings/0x409/serialnumber
    ls /sys/class/udc | grep dummy | head -1 >$G/UDC
}
unplug() { echo "" >$G/UDC 2>/dev/null; sleep 0.5; }
mkdir -p $G/strings/0x409 $G/configs/c.1 $G/functions/hid.usb0
echo 0x1d6b >$G/idVendor; echo 0x0104 >$G/idProduct
echo "Vt Works" >$G/strings/0x409/manufacturer; echo "Flash Drive" >$G/strings/0x409/product
echo 1 >$G/functions/hid.usb0/protocol; echo 1 >$G/functions/hid.usb0/subclass; echo 8 >$G/functions/hid.usb0/report_length
printf '\x05\x01\x09\x06\xa1\x01\x05\x07\x19\xe0\x29\xe7\x15\x00\x25\x01\x75\x01\x95\x08\x81\x02\x95\x01\x75\x08\x81\x03\x95\x06\x75\x08\x15\x00\x25\x65\x05\x07\x19\x00\x29\x65\x81\x00\xc0' >$G/functions/hid.usb0/report_desc
ln -sfn $G/functions/hid.usb0 $G/configs/c.1/
vigil_install enforce desktop
trap 'unplug; rm -f $G/configs/c.1/hid.usb0; rmdir $G/configs/c.1 $G/functions/hid.usb0 $G/strings/0x409 $G 2>/dev/null; vigil_uninstall >/dev/null 2>&1' EXIT
known() { [[ -s /var/lib/vigil-keyboards/known.json ]]; }
wait_until 10 known || fail "the service does not run: $(journalctl -u vigil-keyboards -n 5 --no-pager)"
alarms() { json_decisions | grep -c "\"$1\""; }
is() { [[ $(alarms "$1") == "$2" ]]; }
typing() { grep -q "Vt Works" /proc/bus/input/devices; }
plug aaa
wait_until 10 is new_keyboard 1 || fail "not told: $(journalctl -u vigil-keyboards -n 5 --no-pager; cat /proc/bus/input/devices)"
json_decisions | grep '"new_keyboard"' | grep -q "Flash Drive (1d6b:0104)" || fail "it is not named: $(V decisions -n 3)"
typing || fail "it was switched off without being asked to"
unplug; plug aaa; wait_until 10 typing; sleep 2
is new_keyboard 1 || fail "a known keyboard was told again"
unplug
V settings --help >/dev/null
sed -i 's/^new_keyboard = .*/new_keyboard = "hold"/' /etc/vigil/vigil.toml; systemctl restart vigil-core
up() { V status 2>/dev/null | grep -q '^vigil-sensor '; }
wait_until 15 up || fail "core did not come back"
plug bbb
if ! grep -q "AT Translated" /proc/bus/input/devices; then
    wait_until 10 is new_keyboard 2 || fail "not told"
    sleep 1; typing || fail "the only keyboard was switched off"
    pass
fi
wait_until 10 is keyboard_held 1 || fail "not held: $(journalctl -u vigil-keyboards -n 5 --no-pager)"
wait_until 3 eval '! typing' || fail "it still types"
id=$(V keyboards | sed -n 's/.*HELD: sudo vigil keyboards allow //p')
[[ -n $id ]] || fail "the held one is not listed: $(V keyboards)"
runuser -u nobody -- "$BIN_DIR/vigil" keyboards allow "$id" 2>/dev/null && fail "anyone can allow it"
V keyboards allow "$id" || fail "could not be allowed"
wait_until 5 typing || fail "it was allowed and does not type"
sleep 2
is keyboard_held 1 || fail "held again after it was allowed"
json_decisions | grep -q "klavyesine izin verildi" || fail "allowing is not in the log"
unplug; plug bbb; wait_until 10 typing || fail "a known keyboard is held"
pass
