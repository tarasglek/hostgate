# Static build of rb-allowlist, same toolchain as miniflux-minipg/image (pgkit).
FROM ocaml/opam:alpine-3.24-ocaml-4.14@sha256:4c34d8c8c0c5855c3dc1e7a7641bdb9d7fe0a32a3b8049aa4f8634b24ac53171 AS build
RUN opam install -y dune.3.19.1 inotify.2.6 bos.0.3.0 ocamlfind
COPY --chown=opam src/ ./src/
COPY --chown=opam test/ ./test/
RUN cd src && opam exec -- ocamlfind ocamlopt -package unix,inotify,bos -linkpkg -ccopt "-static -no-pie" \
      -o rb-allowlist names.ml main.ml && strip rb-allowlist && ! ldd rb-allowlist
RUN cd src && opam exec -- ocamlfind ocamlopt -package unix,bos -linkpkg -o test_names names.ml ../test/test_names.ml \
 && ./test_names

FROM scratch AS bin
COPY --from=build /home/opam/src/rb-allowlist /home/opam/src/test_names /
