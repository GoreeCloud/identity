FROM golang:1.27.4 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 go build -trimpath -o /identity ./cmd/identity
FROM scratch
COPY --from=build /identity /identity
USER 65532:65532
ENTRYPOINT ["/identity","serve"]
