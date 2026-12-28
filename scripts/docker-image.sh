# Sourced by build-static.sh and build-gui.sh: builds a build-container image with the Docker
# library base images from the first registry mirror that answers. Anonymous pulls are rate
# limited per IP (public.ecr.aws: "429 Data limit exceeded" on shared CI runners), so each
# mirror gets two attempts before the next one is tried.
# Usage: build_image IMAGE DOCKERFILE LABEL_VALUE
SESA_LIBRARY_MIRRORS="${SESA_LIBRARY_MIRRORS:-mirror.gcr.io/library public.ecr.aws/docker/library docker.io/library}"

build_image() {
  local image="$1" dockerfile="$2" want="$3" library attempt
  for library in $SESA_LIBRARY_MIRRORS; do
    for attempt in 1 2; do
      if docker build -q --build-arg "LIBRARY=$library" --label "sesa.dockerfile=$want" \
        -f "$dockerfile" -t "$image" contrib/build >/dev/null; then
        return 0
      fi
      echo "==> docker build with $library failed (attempt $attempt)" >&2
      sleep $((attempt * 15))
    done
  done
  return 1
}
