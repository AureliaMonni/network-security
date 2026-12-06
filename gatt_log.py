import re
from scapy.layers.bluetooth import ATT_Handle_Value_Notification
from pathlib import Path

from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE
from scapy.plist import PacketList


def load_capture(path: Path) -> PacketList:
    """Read the packets from a capture file in capture order."""
    return rdpcap(str(path))


capture_path = Path(__file__).with_name("capture-8-3.pcap")
packets = load_capture(capture_path)

TARGET_ACCESS_ADDRESS = 0xe95fa455
LOG_DATA_HANDLE = 0x0030

fragments: dict[int, bytes] = {}

for packet in packets:
    if BTLE not in packet:
        continue
    if packet[BTLE].access_addr != TARGET_ACCESS_ADDRESS:
        continue
    if ATT_Handle_Value_Notification not in packet:
        continue

    notification = packet[ATT_Handle_Value_Notification]
    if notification.gatt_handle != LOG_DATA_HANDLE:
        continue

    value: bytes = notification.value
    sequence = int.from_bytes(value[:2], byteorder="little")
    fragments[sequence] = value[2:]

print(f"Unique fragments: {len(fragments)}")
print(f"Fragment 0: {fragments[0]!r}")

log_bytes = b"".join(fragments[seq] for seq in range(len(fragments)))

match = re.search(rb"netsec\{[^}\r\n]+\}", log_bytes)
if match is None:
    print("Flag not found")
else:
    print(f"Flag: {match.group().decode('ascii')}")