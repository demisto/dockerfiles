# Last modified: 2026-12-20T16:44:09.862387+00:00
FROM demisto/powershell-ubuntu:7.5.0.16085467

RUN mkdir /root/.ssh
#Supressing the interactive host verification prompt
RUN echo "StrictHostKeyChecking no" >> /root/.ssh/config
#Supressing the 'Permanently added '<ssh-host-name>' (ECDSA) to the list of known hosts' warning.
RUN echo "LogLevel ERROR" >> /root/.ssh/config

RUN apt-get update && apt-get install -y --no-install-recommends openssh-client
