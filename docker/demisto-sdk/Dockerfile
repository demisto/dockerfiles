# Last modified: 2026-12-08T10:07:02.351502+00:00
FROM demisto/python3-deb:3.12.16.15586092

WORKDIR /content


ADD https://raw.githubusercontent.com/demisto/demisto-sdk/master/package.json /content/
ADD https://raw.githubusercontent.com/demisto/demisto-sdk/master/package-lock.json /content/

ADD requirements.txt .


RUN apt-get update && apt-get -y --no-install-recommends upgrade && apt-get install \
    git \
    gcc \
    ca-certificates \
    curl \
    gnupg \
    lsb-release \
    make \
    build-essential \
    libssl-dev zlib1g-dev libbz2-dev \
    libreadline-dev libsqlite3-dev wget llvm libncurses5-dev libncursesw5-dev \
    xz-utils tk-dev libffi-dev liblzma-dev zsh \
    libffi-dev python3-dev gfortran g++ pkg-config libhdf5-dev \
    -y \
    # install node - node distributions: https://github.com/nodesource/distributions
    && curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
    && apt update \
    && apt-get install -y nodejs \
    # install docker
    && ARCH=$(uname -m) && if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then ARCH="aarch64"; else ARCH="x86_64"; fi \
    && curl -fsSL "https://download.docker.com/linux/static/stable/$ARCH/docker-27.5.1.tgz" | tar xz \
    && mv docker/docker /usr/local/bin/ \
    && rm -rf docker \
    # base image ships an outdated pip 25.0.1
    && python3 -m pip install --no-cache-dir --upgrade pip \
    && python3 -m pip install --no-cache-dir -r requirements.txt \
    # demisto-py and demisto-sdk cap certifi, uv and packaging; sdk only shells out to the uv binary
    && python3 -m pip install --no-cache-dir --no-deps certifi==2026.10.23 uv==0.13.7 virtualenv==21.15.6 \
    && npm install -g npm@latest \
    # npm bundles its own tar and ip-address; overrides cannot reach them
    && NPM_BUNDLE="$(npm root -g)/npm/node_modules" \
    && mkdir -p /tmp/npm-deps && cd /tmp/npm-deps && npm init -y \
    && npm install --no-audit --no-fund tar@8.0.2 ip-address@10.7.1 brace-expansion@5.0.12 \
    && rm -rf "$NPM_BUNDLE/tar" "$NPM_BUNDLE/ip-address" "$NPM_BUNDLE/brace-expansion" \
    && cp -a node_modules/tar "$NPM_BUNDLE/" \
    && cp -a node_modules/ip-address "$NPM_BUNDLE/" \
    && cp -a node_modules/brace-expansion "$NPM_BUNDLE/" \
    && mkdir -p "$NPM_BUNDLE/tar/node_modules" \
    && for dep in node_modules/*; do \
           depname=$(basename "$dep"); \
           if [ "$depname" != "tar" ] && [ "$depname" != "ip-address" ] && [ "$depname" != "brace-expansion" ] && [ "$depname" != ".bin" ]; then \
               cp -a "$dep" "$NPM_BUNDLE/tar/node_modules/"; \
           fi; \
       done \
    && cd /content && rm -rf /tmp/npm-deps \
    # "content" collides with the public npm package name
    && node -e "const fs=require('fs'); const pkg=JSON.parse(fs.readFileSync('./package.json')); pkg.name='demisto-sdk-content-deps'; pkg.private=true; pkg.overrides={...pkg.overrides, 'linkify-it':'^5.0.1', 'markdown-it':'^14.3.2'}; fs.writeFileSync('./package.json', JSON.stringify(pkg));" \
    && npm install --package-lock-only \
    && npm ci \
    && npm install -g jsdoc-to-markdown@9.1.3 \
    && npm list \
    && demisto-sdk --version

# Default demisto-sdk help
CMD ["demisto-sdk", "--help"]
