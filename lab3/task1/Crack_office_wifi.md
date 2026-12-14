# Task 1 - Crack the office Wifi

## Network Identification

First, I opened the provided capture in Wireshark and used the following filter to identify the target network:

```text
    wlan.ssid == "Acme-WiFi"
```
![img_1.png](images/imgg_1.png)

I identified the network Acme-WiFi with BSSID 00:1a:1e:aa:df:df.

## Four-way handshake analysis
Next, I used the eapol filter to identify the WPA2 four-way handshakes:
```text
    eapol
```
![img.png](images/img.png)

To focus only on the target network, I applied:

```text
    eapol && wlan.bssid == 00:1a:1e:aa:df:df
```
![img_1.png](images/img_1.png)

I identified two complete handshakes at frames 820–823 and 848–851.

## Password recovery
 The password starts with Acme followed by six digits.

First, I converted the capture into Hashcat format using hcxpcapngtool:

```text
    hcxpcapngtool -o task1-all.22000 'capture-8.pcap'
```
Since the capture contains multiple networks, I selected only the hashes belonging to Acme-WiFi:
```text
    awk -F'*' 'tolower($6)=="41636d652d57694669"' task1-all.22000 > task1-acme.22000
```
The hexadecimal value 41636d652d57694669 represents the SSID Acme-WiFi.

Then, I used Hashcat with a mask attack:

```text
    hashcat -m 22000 -a 3 task1-acme.22000 --show
```

![img.png](images/imggg.png)

The -m 22000 option selects the WPA-PBKDF2-PMKID+EAPOL format, while -a 3 enables the mask attack. Each ?d represents one digit from 0 to 9.

The recovered passphrase was: Acme898136.

## Traffic decryption 
After recovering the password, I opened Wireshark preferences and went to:

Protocols → IEEE 802.11 → Decryption Keys

I enabled decryption and added a wpa-pwd key with the following value:

```text
    Acme898136:Acme-WiFi
```

![img.png](images/imgwire.png)

Wireshark could then decrypt the protected traffic using the recovered passphrase and the captured handshake.

I then focused on POST requests:
```text
    http.request.method == "POST"
```
![img_2.png](images/img_2.png)

The decrypted packet contained a POST /api/notes request sent to intranet.acme.test, revealing the flag:

```text
    netsec{e9ba37fb48a7eaa6e850bfdb7d40e2dc}
```