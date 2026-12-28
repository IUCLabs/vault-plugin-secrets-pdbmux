FROM scratch
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/vault-plugin-secrets-pdbmux /vault-plugin-secrets-pdbmux
ENTRYPOINT ["/vault-plugin-secrets-pdbmux"]
