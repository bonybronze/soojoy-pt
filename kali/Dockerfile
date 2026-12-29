FROM kalilinux/kali-rolling:latest

ARG APT_MIRROR=http://mirrors.tuna.tsinghua.edu.cn/kali

RUN set -eux; \
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/kali.sources; do \
      if [ -f "$f" ]; then \
        sed -i "s#http://http.kali.org/kali#${APT_MIRROR}#g; s#https://http.kali.org/kali#${APT_MIRROR}#g" "$f"; \
      fi; \
    done; \
    apt-get -o Acquire::https::Verify-Peer=false update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server ca-certificates curl wget procps iproute2 iputils-ping \
      python3 python3-pip bash-completion apt-utils sudo xxd libcap2-bin \
      baresip baresip-ffmpeg; \
    apt-get clean; rm -rf /var/lib/apt/lists/*

RUN mkdir -p /run/sshd /root/.ssh && chmod 700 /root/.ssh && ssh-keygen -A \
    && for k in /etc/ssh/ssh_host_*_key; do [ -e "$k" ] && chmod 600 "$k" && chown root:root "$k"; done

COPY kali/entrypoint-kali.sh /usr/local/bin/entrypoint-kali.sh
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint-kali.sh && chmod +x /usr/local/bin/entrypoint-kali.sh

EXPOSE 22
ENTRYPOINT ["/usr/local/bin/entrypoint-kali.sh"]
