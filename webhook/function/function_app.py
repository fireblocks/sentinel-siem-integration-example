import logging
import os

import azure.functions as func

import poller
import webhook

app = func.FunctionApp()

_capture_store = None
_uploader = None


@app.timer_trigger(
    schedule="%RECONCILE_SCHEDULE%", arg_name="timer", run_on_startup=False, use_monitor=True
)
def poll_audit_logs(timer: func.TimerRequest) -> None:
    """Reconcile job: pull recent Fireblocks audit events and upload them to Sentinel.

    This optional job reads the Audit Logs API on a schedule and uploads the events
    it reads. The Channel column marks which path delivered each row.
    """
    if timer.past_due:
        logging.warning("Timer is past due; running now.")
    poller.run_once()


# Anonymous is deliberate. The receiver authenticates each request with the signed
# token check inside webhook.handle_delivery, and the allowedSourceIps template
# parameter adds an optional address restriction.
#
# With the output binding, the host writes the queue message after this function
# returns, so an enqueue failure is raised by the host and not by handle_delivery.
@app.route(route="audit_webhook", methods=["POST"], auth_level=func.AuthLevel.ANONYMOUS)
@app.queue_output(
    arg_name="msg", queue_name="%WEBHOOK_QUEUE_NAME%", connection="AzureWebJobsStorage"
)
def audit_webhook(req: func.HttpRequest, msg: func.Out[str]) -> func.HttpResponse:
    """Receive one Fireblocks audit-event webhook and queue it for processing."""
    global _capture_store
    settings = webhook.WebhookSettings.from_env()
    if settings.auth_mode == "capture" and _capture_store is None:
        _capture_store = webhook.TableCaptureStore(
            settings.state_account_url,
            settings.capture_table,
            settings.capture_max,
            settings.capture_retention_days,
        )
    code, text = webhook.handle_delivery(
        dict(req.headers.items()),
        req.get_body(),
        settings,
        enqueue=msg.set,
        capture_store=_capture_store,
    )
    return func.HttpResponse(text, status_code=code, mimetype="text/plain")


@app.queue_trigger(
    arg_name="msg", queue_name="%WEBHOOK_QUEUE_NAME%", connection="AzureWebJobsStorage"
)
def process_webhook_event(msg: func.QueueMessage) -> None:
    """Parse one queued webhook delivery and upload its events to Sentinel."""
    global _uploader
    if _uploader is None:
        # Only the ingestion settings are needed here, so this does not call
        # poller.Settings.from_env(), which also demands the Fireblocks API key.
        _uploader = poller.build_uploader(
            _need("DCR_ENDPOINT"), _need("DCR_IMMUTABLE_ID"), _need("DCR_STREAM_NAME")
        )
    webhook.process_with_poison_log(
        msg.get_body().decode("utf-8"),
        _uploader,
        msg.dequeue_count,
        msg.id,
        poller.env_positive_int("WEBHOOK_MAX_DEQUEUE", 5),
    )


def _need(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required setting {name}")
    return value
