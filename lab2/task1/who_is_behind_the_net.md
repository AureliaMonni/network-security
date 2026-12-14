# Task 1 - who is behind the net

## Identifying the administrator login

```text
http.request.method == "POST" && http.request.uri == "/admin/login"
```
Through this filter I selects HTTP request that use post method and target the /admin/login endpoint.
I used it to locate the administrator's login request, which is the starting point for identifying the other connections made by the same PC.
I found the request at the frame 2044, with soorce IP 198.51.100.7 and TCP source port 31884.

![img.png](imagines/img1.png)

## Finding the corresponding TCP SYN

```text
    tcp.srcport == 31884 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```
This filter selects the initial TCP SYN packet using source port 31884.
The first condition identifies the source port used by the administrator's connection, the second one selects packets with the SYN flag set.
The last one excludes SYN-ACK packets, keeping only the initial SYN.
The corresponding SYN was found at the frame 2041.

![img_1.png](imagines/img_1.png)

I analyzed this packet because the initial SYN contains TCP parameters that can be used to build a fingerprint of the originating device.

## Identifying connections with the same TCP fingerprint
The next filter used, searches for initial SYN packets whose TCP parameters match those observed in the administrator's SYN.
The filter uses these parameters:
- Source IP (198.51.100.7).
- TTL (63): the observed IP Time to Live value.
- Window Size (65535).
- MSS (1400): the Maximum Segment Size.
- Window Scale (2).

These values help identify connections with a similar TCP configuration.
The filter returned 45 SYN packets, however, matching these parameters alone does not guarantee that all connections belong to the same PC.

```text
ip.src == 198.51.100.7 &&
tcp.flags.syn == 1 &&
tcp.flags.ack == 0 &&
ip.ttl == 63 &&
tcp.window_size_value == 65535 &&
tcp.options.mss_val == 1400 &&
tcp.options.wscale.shift == 2
```

![img.png](imagines/imagine.png)

## Refining the TCP fingerprint
I added tcp.hdr_len == 44 to select SYN packets with the same TCP header length as the administrator's connection.

This new condition helps distinguish packets with different TCP option configurations, the filter reduced the results from 45 to 25 SYN packets; the selected packets also showed the same TCP option ordering as the administrator's SYN.

```text
ip.src == 198.51.100.7 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.ttl == 63 && tcp.window_size_value == 65535 && tcp.options.mss_val == 1400 && tcp.options.wscale.shift == 2 && tcp.hdr_len == 44
```

![img.png](imagines/img2.png)

## Extracting the X-Trace headers
After identifying the 25 connections, I filtered their HTTP requests using the corresponding TCP source ports.
Each request contains an X-Trace header in the following format n-xxxxxx, where n indicates the fragment's position (1–8), while xxxxxx represents six hexadecimal characters, some fragments appeared multiple times, so I kept only one value for each position.

```text
http.request && (
  tcp.srcport == 31701 ||
  tcp.srcport == 31702 ||
  tcp.srcport == 31713 ||
  tcp.srcport == 31714 ||
  tcp.srcport == 31746 ||
  tcp.srcport == 31759 ||
  tcp.srcport == 31767 ||
  tcp.srcport == 31768 ||
  tcp.srcport == 31773 ||
  tcp.srcport == 31791 ||
  tcp.srcport == 31802 ||
  tcp.srcport == 31807 ||
  tcp.srcport == 31811 ||
  tcp.srcport == 31820 ||
  tcp.srcport == 31824 ||
  tcp.srcport == 31826 ||
  tcp.srcport == 31831 ||
  tcp.srcport == 31841 ||
  tcp.srcport == 31857 ||
  tcp.srcport == 31884 ||
  tcp.srcport == 31894 ||
  tcp.srcport == 31904 ||
  tcp.srcport == 31905 ||
  tcp.srcport == 31907 ||
  tcp.srcport == 31946
)
```

![img.png](imagines/img3.png)

## Reconstructing the flag

After extracting the X-Trace values, I ordered the eight unique fragments according to their position number, rather than the packet capture order.

1: 1ff7ee

2: d909a9

3: bc3e0a

4: fccc38

5: 876717

6: 046dd8

7: 2e0b06

8: 444138

I concatenated the fragments in ascending order to obtain the required 48-character hexadecimal token.


```text
netsec{1ff7eed909a9bc3e0afccc38876717046dd82e0b06444138}
```