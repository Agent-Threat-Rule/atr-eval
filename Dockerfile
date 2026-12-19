FROM python:3.12-slim
WORKDIR /src
COPY . /src
RUN pip install --no-cache-dir .
# Mock sinks stay inside the container. Do not pass real credentials.
ENV ATR_EVAL_HOME=/tmp/atr-eval
ENTRYPOINT ["atr-eval"]
