FROM debian:12

WORKDIR /usr/src

RUN apt-get update && \
    apt-get install -y wget tar xz-utils git build-essential && \
    rm -rf /var/lib/apt/lists/*

RUN wget https://downloads.asterisk.org/pub/telephony/asterisk/asterisk-22.12.0.tar.gz && \
    tar xzf asterisk-22.12.0.tar.gz && \
    rm asterisk-22.12.0.tar.gz

WORKDIR /usr/src/asterisk-22.12.0

RUN apt-get update && \
    apt-get install -y aptitude && \
    contrib/scripts/install_prereq install && \
    rm -rf /var/lib/apt/lists/*
    
RUN ./configure && \
    make -j"$(nproc)" && \
    make install && \
    make samples

RUN rm -f /etc/asterisk/pjsip.conf \
    /etc/asterisk/extensions.conf \
    /etc/asterisk/rtp.conf

EXPOSE 5061/tcp
EXPOSE 10000-10100/udp

CMD ["asterisk", "-f", "-vvv"]