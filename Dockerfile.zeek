FROM zeek/zeek:latest
RUN zkg autoconfig --force && zkg refresh && zkg install --force zeek/foxio/ja4-zeek-scripts
RUN useradd -r -u 1001 -s /sbin/nologin zeek
USER zeek