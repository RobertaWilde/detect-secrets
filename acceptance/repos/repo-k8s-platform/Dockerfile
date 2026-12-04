FROM registry.example.invalid/platform-base:1.4
LABEL maintainer="platform-team@example.invalid"
LABEL org.opencontainers.image.revision="7ddea8b926a21e0ef1743e24a817609318f2ffbe"
ENV CLUSTER_NAME="docker-eks-WJtXG3HAMVgg4DJgdazssdgJPJpKVu"
ENV BUCKET_NAME="docker-assets-u83wSy93aWkNpUqAEyzyaurJEm5Rtnij"
ARG CHECKSUM="b214cb9bbf9ce6fcdad3dd1b885a1bfd7d1481ecc186715e127901f769fd3a4d"
ENV RANDOM_SUFFIX="zbWdmB4gcKJ6sstdH5EJDhRURHDBMUXb"
COPY . /app
CMD ["python", "/app/main.py"]
