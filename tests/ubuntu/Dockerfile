FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server iproute2 procps python3-venv ca-certificates mawk && useradd -m -s /bin/sh inventory && mkdir -p /run/sshd /etc/nginx/sites-enabled /home/inventory/.ssh && chown inventory:inventory /home/inventory/.ssh
COPY default /etc/nginx/sites-enabled/default
RUN python3 -m venv /opt/lab && /opt/lab/bin/pip install typer fastapi uvicorn pydantic pyyaml
COPY start.sh /opt/start.sh
ENTRYPOINT ["sh","/opt/start.sh"]
