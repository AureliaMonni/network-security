# Task 2: Smart lock

## Identifying the challenges

```text
btatt.opcode == 0x1b && len(btatt.value) == 4
```
![img.png](images/img.png)

I found seven 4-byte notifications on handle `0x0022`. Each connection had a different challenge.

## Checking the first connection up to the challenge

```text
btatt && btle.access_address == 0xbfa1af74 && frame.number <= 18
```
![img_1.png](images/img_1.png)

I used the access address to isolate the first connection. Frames 12 and 13 show the counter read before the challenge in frame 18.

## Comparing the counter readings

```text
btatt.opcode == 0x0b && btatt.handle == 0x002a
```
![img_2.png](images/img_2.png)
I compared the seven Read Responses. Interpreting the two bytes in little-endian order gave consecutive values from 365 to 371.

## Following the first command and response

```text
btatt && btle.access_address == 0xbfa1af74 && frame.number >= 18
```
![img_3.png](images/img_3.png)

Frame 18 shows the challenge. The app sent the command in frame 21. The lock acknowledged the write in frame 22 and sent its status separately in frame 23.

## Comparing commands and status notifications
```text
(btatt.opcode == 0x12 && btatt.handle == 0x0025) || (btatt.opcode == 0x1b && btatt.handle == 0x0027)
```
![img_4.png](images/img_4.png)
I matched each Write Request with the status notification on the same connection. All 14 ATT values were 11 bytes long.


## Reviewing the first exchange in one view

```text
btatt && btle.access_address == 0xbfa1af74 && frame.number >= 12 && frame.number <= 23
```

![img_5.png](images/img_5.png)

This view shows eight ATT packets, from the counter request to the status notification. It also includes the configuration write and its acknowledgement in frames 14 and 15.