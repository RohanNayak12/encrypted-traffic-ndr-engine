FROM zeek/zeek:latest
RUN zkg autoconfig --force && zkg refresh && zkg install --force zeek/foxio/ja4-zeek-scripts