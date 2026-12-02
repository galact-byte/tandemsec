use super::{
    Ctx, Fail, Reply, StatusCode, Value, json, json_response, prepare_scan, tool_import_summary,
};
use std::sync::{Arc, Mutex};
use tandem_project::ScanCancellation;

pub(super) struct ScanJob {
    project: String,
    state: Arc<Mutex<Value>>,
    cancellation: ScanCancellation,
    task: tokio::task::JoinHandle<()>,
}

pub(super) fn start(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let prepared = prepare_scan(ctx, pid, body)?;
    if prepared.options.is_none() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "background scans require dddd-next native options",
        ));
    }
    let mut jobs = ctx.scan_jobs.borrow_mut();
    if jobs
        .values()
        .any(|job| job.project == pid && !job.task.is_finished())
    {
        return Err(Fail::new(
            StatusCode::CONFLICT,
            "a scan is already running for this project",
        ));
    }
    // Finished entries are bounded; active jobs are never evicted.
    if jobs.len() >= 64 {
        jobs.retain(|_, job| !job.task.is_finished());
    }
    if jobs.len() >= 64 {
        return Err(Fail::new(StatusCode::CONFLICT, "too many running scans"));
    }
    let id = super::new_token();
    let initial = json!({"id":id, "status":"running"});
    let state = Arc::new(Mutex::new(initial.clone()));
    let task_state = state.clone();
    let cancellation = ScanCancellation::default();
    let signal = cancellation.clone();
    let data = ctx.data.clone();
    let task_id = id.clone();
    let task = tokio::task::spawn_local(async move {
        let result = prepared.run(&data, signal.clone()).await;
        let final_state = if signal.is_cancelled() {
            json!({"id":task_id,"status":"stopped"})
        } else {
            match result {
                Ok(imported) => {
                    json!({"id":task_id,"status":"completed","result":tool_import_summary(&imported)})
                }
                Err(error) => json!({"id":task_id,"status":"failed","error":error.to_string()}),
            }
        };
        *task_state.lock().expect("scan state poisoned") = final_state;
    });
    jobs.insert(
        id,
        ScanJob {
            project: pid.into(),
            state,
            cancellation,
            task,
        },
    );
    let mut response = json_response(&initial);
    *response.status_mut() = StatusCode::ACCEPTED;
    Ok(response)
}

pub(super) fn status(ctx: &Ctx, pid: &str, id: &str) -> Reply {
    let jobs = ctx.scan_jobs.borrow();
    let job = jobs
        .get(id)
        .filter(|job| job.project == pid)
        .ok_or_else(|| Fail::new(StatusCode::NOT_FOUND, "scan not found"))?;
    Ok(json_response(
        &job.state.lock().expect("scan state poisoned"),
    ))
}

pub(super) fn stop(ctx: &Ctx, pid: &str, id: &str) -> Reply {
    let jobs = ctx.scan_jobs.borrow();
    let job = jobs
        .get(id)
        .filter(|job| job.project == pid)
        .ok_or_else(|| Fail::new(StatusCode::NOT_FOUND, "scan not found"))?;
    if !job.task.is_finished() {
        job.cancellation.cancel();
    }
    Ok(json_response(&json!({"id":id,"stop_requested":true})))
}

pub(super) fn cancel_project(ctx: &Ctx, pid: &str) {
    for job in ctx
        .scan_jobs
        .borrow()
        .values()
        .filter(|job| job.project == pid)
    {
        job.cancellation.cancel();
    }
}

pub(super) async fn shutdown(ctx: &Ctx) {
    let jobs: Vec<_> = ctx
        .scan_jobs
        .borrow_mut()
        .drain()
        .map(|(_, job)| job)
        .collect();
    for job in &jobs {
        job.cancellation.cancel();
    }
    for job in jobs {
        let _ = job.task.await;
    }
}
