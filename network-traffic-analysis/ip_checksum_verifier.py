from scapy.all import rdpcap, IP

pcap_file = "/mnt/c/2019-12-25-traffic-analysis-exercise.pcap/2019-12-25-traffic-analysis-exercise.pcap"
packets = rdpcap(pcap_file)

for i, pkt in enumerate(packets):
    if IP in pkt:
        original = pkt[IP].chksum
        del pkt[IP].chksum
        pkt2 = IP(bytes(pkt))
        recalculated = pkt2.chksum

        print(f"Packet {i+1}")
        print(f"Original Checksum     : {hex(original)}")
        print(f"Recalculated Checksum : {hex(recalculated)}")
        print("-" * 40)

