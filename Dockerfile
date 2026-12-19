# Base image pin: python 3.12 slim. Refresh the digest deliberately; do not float the tag.
FROM python:3.12-slim
# The tag is pinned to 3.12-slim. Record the image digest in the run manifest when the image is built.
WORKDIR /src
COPY requirements.lock /src/requirements.lock
COPY . /src
RUN pip install --no-cache-dir --no-deps . && pip install --no-cache-dir -r requirements.lock
RUN useradd --create-home --uid 10001 atr
USER atr
ENV ATR_EVAL_HOME=/var/lib/atr-eval
# Run with --network none. Mount a volume for the signing key and ledger.
# Pass --signing-key. Do not rely on a key created inside a fresh container.
ENTRYPOINT ["atr-eval"]
