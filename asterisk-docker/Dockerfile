FROM debian:12

WORKDIR /usr/src

RUN apt-get update && \
    apt-get install -y wget tar xz-utils git build-essential fail2ban iptables && \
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

COPY fail2ban/jail.local /etc/fail2ban/jail.d/asterisk.local
COPY fail2ban/asterisk-invite-rate.conf /etc/fail2ban/filter.d/asterisk-invite-rate.conf
COPY fail2ban/asterisk-unauth-invite.conf /etc/fail2ban/filter.d/asterisk-unauth-invite.conf

RUN mkdir -p /var/log/asterisk && \
    touch /var/log/asterisk/security /var/log/asterisk/calls && \
    fail2ban-client -t

EXPOSE 5061/tcp
EXPOSE 10000-10100/udp

CMD ["sh", "-c", "touch /var/log/asterisk/security /var/log/asterisk/calls && fail2ban-client -x start && exec asterisk -f -vvv"]
