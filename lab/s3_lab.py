#!/usr/bin/env python3
"""Apoio ao teste de envio para armazenamento S3 (laboratório e CI). Precisa do boto3.

    python3 lab/s3_lab.py criar                 cria o balde
    python3 lab/s3_lab.py url <chave>           imprime uma URL pré-assinada para PUT nessa chave
    python3 lab/s3_lab.py sha256 <chave>        baixa o objeto e imprime o SHA-256 (conferência no destino)

O servidor e as credenciais vêm de S3_ENDPOINT, S3_BALDE, AWS_ACCESS_KEY_ID e
AWS_SECRET_ACCESS_KEY. Serve para qualquer armazenamento compatível com S3
(AWS, MinIO, SeaweedFS, Garage, Ceph).
"""
import hashlib
import os
import sys

import boto3
from botocore.config import Config

ENDPOINT = os.environ.get("S3_ENDPOINT", "http://127.0.0.1:8333")
BALDE = os.environ.get("S3_BALDE", "coletas")


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    s3 = boto3.client("s3", endpoint_url=ENDPOINT, region_name=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
                      config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
    cmd = sys.argv[1]
    if cmd == "criar":
        s3.create_bucket(Bucket=BALDE)
        print("balde criado:", BALDE)
    elif cmd == "url" and len(sys.argv) == 3:
        print(s3.generate_presigned_url("put_object", Params={"Bucket": BALDE, "Key": sys.argv[2]}, ExpiresIn=3600))
    elif cmd == "sha256" and len(sys.argv) == 3:
        h = hashlib.sha256()
        for parte in s3.get_object(Bucket=BALDE, Key=sys.argv[2])["Body"].iter_chunks(1 << 20):
            h.update(parte)
        print(h.hexdigest())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
