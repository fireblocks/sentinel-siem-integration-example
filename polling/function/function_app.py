import logging

import azure.functions as func

from poller import run_once

app = func.FunctionApp()


@app.timer_trigger(
    schedule="0 * * * * *", arg_name="timer", run_on_startup=False, use_monitor=True
)
def poll_audit_logs(timer: func.TimerRequest) -> None:
    """Pull new Fireblocks audit events once a minute and send them to Sentinel."""
    if timer.past_due:
        logging.warning("Timer is past due; running now.")
    run_once()
