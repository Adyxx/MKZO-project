FROM debian:12
WORKDIR /root/

RUN apt-get update && \
    apt-get install -y g++ libncurses-dev libssl-dev openssl libpcap-dev libnet1-dev make cmake wget && \
    rm -rf /var/lib/apt/lists/*

RUN wget https://github.com/SIPp/sipp/releases/download/v3.7.2/sipp-3.7.2.tar.gz && \
    tar -xzf sipp-3.7.2.tar.gz && \
    rm sipp-3.7.2.tar.gz

WORKDIR /root/sipp-3.7.2

RUN cmake . -DUSE_PCAP=1 -DUSE_SSL=1 && \
    make && \
    make install

WORKDIR /root/

ENTRYPOINT ["sipp"]