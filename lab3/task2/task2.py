from pathlib import Path

# Caricamento dei frame cifrati
frames = {}

for line in Path("ciphertext.txt").read_text().splitlines():
    number, hex_data = line.split()
    frames[int(number)] = bytes.fromhex(hex_data)

# Rimuovo il MIC di 8 byte
c1 = frames[192][:-8]
c2 = frames[375][:-8]

# Testo noto
known = Path("expense-form.txt").read_bytes()

# LLC/SNAP (8) + IPv4 (20) + TCP (20)
offset = 48

# Verifica dell'allineamento
assert len(c1) - offset == len(known)
assert len(c2) <= len(c1)

# Recupero del plaintext
plaintext = bytes(
    a ^ b ^ k
    for a, b, k in zip(
        c1[offset:],
        c2[offset:],
        known
    )
)

print("Il messaggio decifrato e':")
print(plaintext.decode("utf-8"))

