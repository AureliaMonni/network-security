# Which app is calling home, task 2

## Inspecting the TLS traffic
I started by looking at the TLS handshakes in the capture, since the HTTPS traffic is encrypted after the handshake, the ClientHello messages were the most useful starting point. 

I displayed them with:
```text
    tls.handshake.type == 1
```
![img.png](images/img.png)

## Locating the known C2 domain
The challenge provides syncbridge.example as a known command-and-control domain. I searched for it in the Server Name Indication field using:
```text
    tls.handshake.extensions_server_name contains "syncbridge"
```
![img_1.png](images/img_1.png)


After selecting the matching packet, I opened its TLS ClientHello details and checked the JA4 value:
```text
    t13d1516h2_8daaf6152771_9829734ff3cf
```

## Identifying related connections
I then used the full JA4 fingerprint as a display filter to find other ClientHello messages with the same TLS characteristics:
```text
    tls.handshake.ja4 == "t13d1516h2_8daaf6152771_9829734ff3cf"
```
![img_3.png](images/img_3.png)


## Recovering the token
For each of the eight connections, I read the SNI and noted its first label, which contains six hexadecimal characters, I kept the original capture order and recorded the following values:

1: ae3d89

2: 36b9c2

3: 7ef84c

4: cb51bf

5: 400c06

6: b3affd

7: b8dd97

8: b4e0bd


Finally, I joined the eight labels without separators to form the 48-character token required by the challenge:
```text
 netsec{ae3d8936b9c27ef84ccb51bf400c06b3affdb8dd97b4e0bd}
```