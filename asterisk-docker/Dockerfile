FROM debian:12

WORKDIR /usr/src

RUN apt-get update && \
    apt-get install -y wget tar xz-utils git build-essential && \
    rm -rf /var/lib/apt/lists/*

RUN wget http://downloads.asterisk.org/pub/telephony/asterisk/asterisk-22-current.tar.gz && \
    tar xvf asterisk-22-current.tar.gz && \
    rm asterisk-22-current.tar.gz

RUN mv asterisk-22* asterisk-src

WORKDIR /usr/src/asterisk-src

RUN apt-get update && \
    cd contrib/scripts && ./install_prereq install && \
    rm -rf /var/lib/apt/lists/*

RUN ./configure && \
    make -j$(nproc) && \
    make install && \
    make samples

RUN rm -f /etc/asterisk/pjsip.conf /etc/asterisk/extensions.conf

RUN wget -O /usr/local/bin/ast_tls_cert \
    https://raw.githubusercontent.com/asterisk/asterisk/master/contrib/scripts/ast_tls_cert && \
    chmod +x /usr/local/bin/ast_tls_cert

WORKDIR /

EXPOSE 5060/udp 5061/tcp 10000-10100/udp

CMD ["asterisk", "-f", "-vvv"]