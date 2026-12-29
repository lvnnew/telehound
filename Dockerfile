# Used by GoReleaser — the telehound binary is injected into the build context.
FROM gcr.io/distroless/static-debian12:nonroot
COPY telehound /telehound
USER nonroot:nonroot
ENTRYPOINT ["/telehound"]
CMD ["--help"]
