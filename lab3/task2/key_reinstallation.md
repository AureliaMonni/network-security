# Task 2 - key reinstallation

## Handshake analysis
First af all, I used this filter in Wireshark to indentify the WPA2 four-way handshakes:
```text
    eapol
```
The capture shows two complete handshakes. I focused on the second one involving the client Apple_06:57:69, because message 3 appears again at frame 270, about 15 seconds after the original handshake ; so I compare frames 88 and 270, they have the same ANonce and the Replay Counter changes from 2 to 3. 
This suggests an attempt to reinstall the same encryption key.

![eapol.png](images/eapol.png)

![img.png](images/img.png)

![img_1.png](images/img_1.png)

## Identification of reused Packet Numbers
Next, I filtered the encrypted frames transmitted by the affected client using this filter:
```text
    wlan.ta == a4:83:e7:06:57:69 && wlan.fc.protected == 1
```

The first condition is about the frames transmitted by the client using its MAC address and the second one selects protected frames.
I added the CCMP Ext. Initialization vector field as a column and sorted the packets by PN and many PN values appears more than once, both before and after the repeated message 3.

![img_2.png](images/img_2.png)

![img_3.png](images/img_3.png)

![img_4.png](images/img_4.png)

## Select of the frames
I select frames 192 and 375 using this filter:

```text
    frame.number == 192 || frame.number == 375
```
![img_5.png](images/img_5.png)

I choose these frames because they were transmitted by the same client and both use PN 12, the first one is captured before the attack and the second one after it. 
Frame 192 contains 1423 bytes of encrypted data, including the encrypted LLC/SNAP header (8), IPv4 (20) and TCP (20) headers, the TCP payload and an 8-byte MIC, the remaining 1367 bytes match the size of expense-form.txt file.

![img_6.png](images/img_6.png)

## Extraction of encrypted data

After identifying frames 192 and 375, I used TShark to extract the encrypted data:

```text
tshark -r capture-8.pcap \
  -Y 'frame.number == 192 || frame.number == 375' \
  -T fields \
  -e frame.number \
  -e data.data > ciphertext.txt
```

The -r option reads the capture file, while -Y selects only frames 192 and 375.
The -T fields option specifies the output format, and -e extracts the frame number and the encrypted data. 
The results are saved in hexadecimal format in ciphertext.txt.

The extracted data contains 1423 bytes for frame 192 and 239 bytes for frame 375, including the final 8-byte MIC in each frame. The MIC is removed in the Python script before performing the XOR operation.