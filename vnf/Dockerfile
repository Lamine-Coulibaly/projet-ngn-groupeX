FROM alpine:3.20
RUN apk add --no-cache nftables iproute2
CMD ["sh", "-c", "nft -f /etc/tranche/nftables.conf && nft -s list ruleset > /run/tranche.ref && exec sleep infinity"]
