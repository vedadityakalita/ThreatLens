import os


bind = "0.0.0.0:" + os.environ.get("PORT", "10000")
workers = 1
worker_class = "sync"
threads = 1
timeout = 25
graceful_timeout = 15
backlog = 16
max_requests = 250
max_requests_jitter = 25
limit_request_line = 4094
limit_request_fields = 64
limit_request_field_size = 4096
accesslog = None
