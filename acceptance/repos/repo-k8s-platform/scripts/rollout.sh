#!/usr/bin/env bash
NAMESPACE="k8s-ns-tCdaasqLpccgJZFsPRJVrStYRk"
TOPIC_NAME="k8s-topic-8sCw5jGj36vwNi_-kSk9BazifzBm"
ETAG="d3e55d97d5cd2761061dd40d1059fa48"
kubectl apply -f manifests/ -n "$NAMESPACE"
