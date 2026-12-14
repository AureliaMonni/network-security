import zlib

SESSIONS = [
    {
        "challenge": "dc44bc02",
        "read_counter": "6d01",
        "cmd": "865ddd5586aa7b81f3b78a",
        "resp": "845ddd5586aa7ba8e2281d",
    },
    {
        "challenge": "37b9f6b6",
        "read_counter": "6e01",
        "cmd": "855cddbe7be0cf19ccfb0a",
        "resp": "845cddbe7be0cfadc78cac",
    },
    {
        "challenge": "82b0a08a",
        "read_counter": "6f01",
        "cmd": "8643dd0b72b6f3b865602f",
        "resp": "8443dd0b72b6f39174ffb8",
    },
    {
        "challenge": "87192120",
        "read_counter": "7001",
        "cmd": "8542dd0edb3759a1d93820",
        "resp": "8442dd0edb375915d24f86",
    },
    {
        "challenge": "62babe5f",
        "read_counter": "7101",
        "cmd": "8641ddeb78a826d919b89b",
        "resp": "8441ddeb78a826f008270c",
    },
    {
        "challenge": "c61a5d07",
        "read_counter": "7201",
        "cmd": "8540dd4fd84b7e3a7a9e6a",
        "resp": "8440dd4fd84b7e8e71e9cc",
    },
    {
        "challenge": "ebf33064",
        "read_counter": "7301",
        "cmd": "8647dd6231261ddbe9f0b6",
        "resp": "8447dd6231261df2f86f21",
    },
]


def challenge_bytes(sessions):
    found = {}
    for i, s in enumerate(sessions):
        cmd = bytes.fromhex(s["cmd"])
        challenge = bytes.fromhex(s["challenge"])
        ks_part = bytes(c ^ p for c, p in zip(cmd[3:7], challenge))
        print(f"Session {i}: keystream[3:7] = {ks_part.hex()}")
        found.setdefault(ks_part.hex(), []).append(i)
    if len(found) != 1:
        print("Inconsistent values across sessions, check the input data")
    return bytes.fromhex(next(iter(found)))


def counter_bytes(sessions):
    found = {}
    for i, s in enumerate(sessions):
        cmd = bytes.fromhex(s["cmd"])
        read_counter = int.from_bytes(bytes.fromhex(s["read_counter"]), "little")
        used_counter = (read_counter + 1).to_bytes(2, "little")
        ks_part = bytes(c ^ p for c, p in zip(cmd[1:3], used_counter))
        print(f"Session {i}: used_counter={read_counter+1} -> keystream[1:3] = {ks_part.hex()}")
        found.setdefault(ks_part.hex(), []).append(i)
    if len(found) != 1:
        print("Inconsistent values, the 'counter+1' assumption may be incorrect")
    return bytes.fromhex(next(iter(found)))


def opcode_byte(sessions, ks_known):
    found = {}
    for i, s in enumerate(sessions):
        resp = bytes.fromhex(s["resp"])
        ks0 = resp[0] ^ 0x00
        print(f"Session {i}: resp byte0={resp[0]:#04x} -> keystream[0] = {ks0:#04x}")
        found.setdefault(ks0, []).append(i)
    if len(found) != 1:
        print("Inconsistent values, some responses may not indicate success")
    return bytes([next(iter(found))])


def crc_bytes(sessions, ks_so_far):
    found = {}
    for i, s in enumerate(sessions):
        cmd = bytes.fromhex(s["cmd"])
        plain7 = bytes(c ^ k for c, k in zip(cmd[:7], ks_so_far[:7]))
        crc = zlib.crc32(plain7) & 0xFFFFFFFF
        crc_bytes = crc.to_bytes(4, "little")
        ks_part = bytes(c ^ p for c, p in zip(cmd[7:11], crc_bytes))
        print(f"Session {i}: plain7={plain7.hex()} crc={crc:#010x} -> keystream[7:11] = {ks_part.hex()}")
        found.setdefault(ks_part.hex(), []).append(i)
    if len(found) != 1:
        print("Inconsistent values")
    return bytes.fromhex(next(iter(found)))


if __name__ == "__main__":
    print("Challenge bytes (keystream[3:7]")
    ks3_7 = challenge_bytes(SESSIONS)

    print("\nCounter bytes (keystream[1:3])")
    ks1_3 = counter_bytes(SESSIONS)

    print("\nOpcode byte (keystream[0])")
    ks0 = opcode_byte(SESSIONS, None)

    partial = bytearray(11)
    partial[0:1] = ks0
    partial[1:3] = ks1_3
    partial[3:7] = ks3_7

    print("\nCRC bytes (keystream[7:11])")
    ks7_11 = crc_bytes(SESSIONS, bytes(partial))
    partial[7:11] = ks7_11

    keystream = bytes(partial)
    print(f"\nRecovered KEYSTREAM: {keystream.hex()}")