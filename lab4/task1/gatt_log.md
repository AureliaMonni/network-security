# GATT log, task 1

## Finding the sensor 
I started by filtering the advertising packets in Wireshark by device name.

```text
    btcommon.eir_ad.entry.device_name == "ENV-MeetingRoom"
```

![img.png](images/img.png)

Frames 152, 153 and 154 were all ADV_IND packets from ENV-MeetingRoom, they showed the same advertising address (AdvA), a4:c1:38:78:a5:0a.

## Following the connection
I used the advertising address to find the connection request sent by the phone.

```text
    btle.advertising_address == a4:c1:38:78:a5:0a
```

![img_1.png](images/img_1.png)

In frame 155, I opened the CONNECT_IND packet and found 0xe95fa455 in the link-layer connection data, I used this access address to follow the connection and exclude traffic from the other sensor.

## Identifying the Log Data characteristic
I filtered the ATT Read By Type responses to check the characteristic declarations.

```text
    btle.access_address == 0xe95fa455 && btatt.opcode == 0x09
```

![img_2.png](images/img_2.png)

Frame 173 contained two custom characteristics. The Log Data UUID, 6e400001-b5a3-f393-e0a9-e50e24dc4179, matched the first declaration, its handle was 0x002f, but the Characteristic Value Handle was 0x0030. I used the latter to filter the notifications.

## Reassembling the log
I selected the Handle Value Notifications for Log Data with the following filter.

```text
    btle.access_address == 0xe95fa455 && btatt.opcode == 0x1b && btatt.handle == 0x0030
```

![img_3.png](images/img_3.png)

The filter returned 74 notifications. In my Python script, I extracted the sequence number from the first two bytes of each value and used it as the key to store the remaining bytes in a dictionary.

Five notifications repeated fragments I had already received. This left 69 distinct fragments, numbered 0 to 68 with no gaps. I joined them in sequence order and decoded the resulting text.

## Finding the flag
The flag was split across four fragments. Frame 255 ended with net, frame 259 started with sec{, and frames 260 and 261 contained the rest of the flag. After reassembling fragments 34 to 37, I could read the full flag.

```text
    netsec{4d57819b02e49911aa57900bb9acbd69}
```