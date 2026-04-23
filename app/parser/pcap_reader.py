from scapy.all import rdpcap
from scapy.packet import Packet, NoPayload
from typing import List


def read_packets(pcap_file: str) -> List[Packet]:
    return list(rdpcap(pcap_file))


def packet_layers(packet: Packet) -> list[str]:
    layers = []
    current = packet
    while current and not isinstance(current, NoPayload):
        layers.append(current.__class__.__name__)
        current = current.payload
    return layers
