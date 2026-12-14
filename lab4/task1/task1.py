import re
from pathlib import Path

from scapy.all import rdpcap
from scapy.layers.bluetooth import ATT_Handle_Value_Notification
from scapy.layers.bluetooth4LE import BTLE


CAPTURE_PATH = Path(__file__).with_name("capture-8-3.pcap")
ACCESS_ADDRESS = 0xE95FA455
LOG_DATA_HANDLE = 0x0030


def extract_flag(capture_path: Path) -> str:
    fragments: dict[int, bytes] = {}

    for packet in rdpcap(str(capture_path)):
        if BTLE not in packet or packet[BTLE].access_addr != ACCESS_ADDRESS:
            continue
        if ATT_Handle_Value_Notification not in packet:
            continue

        notification = packet[ATT_Handle_Value_Notification]
        if notification.gatt_handle != LOG_DATA_HANDLE:
            continue

        value: bytes = notification.value
        sequence = int.from_bytes(value[:2], byteorder="little")
        fragments[sequence] = value[2:]

    log = b"".join(fragments[seq] for seq in range(len(fragments)))

    match = re.search(rb"netsec\{[^}\r\n]+\}", log)
    if match is None:
        raise ValueError("Flag not found in the sensor log.")

    return match.group().decode("ascii")


if __name__ == "__main__":
    print(f"Flag: {extract_flag(CAPTURE_PATH)}")