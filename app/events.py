"""任务管理器 + 进程内事件总线。

- 每个任务维护一个有序事件列表（用于 SSE 回放）和若干订阅队列；
- 事件同时追加到 data/runs/<task_id>/events.jsonl，任务元信息写 meta.json，
  进程重启后可从磁盘恢复任务列表与历史。
"""
import asyncio
import json
import time
import uuid
from pathlib import Path

from . import config


class TaskManager:
    def __init__(self):
        self._tasks: dict[str, dict] = {}
        self.runs_dir = Path(config.settings.data_dir) / "runs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self._load_meta()

    def _load_meta(self):
        if not self.runs_dir.exists():
            return
        for d in sorted(self.runs_dir.iterdir()):
            mf = d / "meta.json"
            if d.is_dir() and mf.exists():
                try:
                    meta = json.loads(mf.read_text(encoding="utf-8"))
                    self._tasks[meta["id"]] = {
                        "meta": meta,
                        "events": [],
                        "queues": set(),
                        "stop": asyncio.Event(),
                        "run_dir": d,
                        "jsonl": d / "events.jsonl",
                        "seq": 0,
                        "stop_emitted": False,
                    }
                    # 服务重启后没有协程继续跑 running/queued 任务；若仍标记运行中，
                    # 前端会永久显示“运行中”，且停止信号无人消费。启动时统一回收为 stopped。
                    if meta.get("status") in ("running", "queued"):
                        meta["status"] = "stopped"
                        meta["interrupted"] = True
                        meta["stop_reason"] = "服务重启，运行中的任务已自动标记为停止（可在任务详情重新生成报告）"
                        self._save_meta(meta["id"])
                except Exception:
                    continue

    def create(self, target: str, prompt: str, mode: str = "agent", command: str = "") -> str:
        tid = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        run_dir = self.runs_dir / tid
        run_dir.mkdir(parents=True, exist_ok=True)
        now = time.time()
        meta = {
            "id": tid,
            "target": target,
            "prompt": prompt,
            "mode": mode,
            "command": command,
            "status": "queued",
            "created_at": now,
            "updated_at": now,
            "turns": 0,
            "tokens": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "report": False,
            "error": "",
        }
        self._tasks[tid] = {
            "meta": meta,
            "events": [],
            "queues": set(),
            "stop": asyncio.Event(),
            "run_dir": run_dir,
            "jsonl": run_dir / "events.jsonl",
            "seq": 0,
            "stop_emitted": False,
        }
        self._save_meta(tid)
        self.emit(tid, "task.created", {"meta": meta})
        return tid

    def _save_meta(self, tid: str):
        t = self._tasks[tid]
        t["meta"]["updated_at"] = time.time()
        (t["run_dir"] / "meta.json").write_text(
            json.dumps(t["meta"], ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def update_meta(self, tid: str, **kw):
        t = self._tasks.get(tid)
        if not t:
            return
        t["meta"].update(kw)
        self._save_meta(tid)

    def emit(self, tid: str, etype: str, data: dict | None = None):
        t = self._tasks.get(tid)
        if not t:
            return None
        t["seq"] += 1
        ev = {"seq": t["seq"], "ts": time.time(), "type": etype, "data": data or {}}
        t["events"].append(ev)
        try:
            with open(t["jsonl"], "a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        except Exception:
            pass
        for q in list(t["queues"]):
            try:
                q.put_nowait(ev)
            except asyncio.QueueFull:
                pass
        return ev

    def subscribe(self, tid: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=2000)
        self._tasks[tid]["queues"].add(q)
        return q

    def unsubscribe(self, tid: str, q: asyncio.Queue):
        t = self._tasks.get(tid)
        if t:
            t["queues"].discard(q)

    def history(self, tid: str) -> list[dict]:
        t = self._tasks.get(tid)
        if not t:
            return []
        if t["events"]:
            return list(t["events"])
        if t["jsonl"].exists():
            out = []
            for line in t["jsonl"].read_text(encoding="utf-8").splitlines():
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
            t["events"] = out
            t["seq"] = out[-1]["seq"] if out else 0
            return out
        return []

    def get(self, tid: str):
        return self._tasks.get(tid)

    def list_meta(self) -> list[dict]:
        return [
            t["meta"]
            for t in sorted(self._tasks.values(), key=lambda x: x["meta"]["created_at"], reverse=True)
        ]

    def request_stop(self, tid: str) -> bool:
        t = self._tasks.get(tid)
        if t:
            t["stop"].set()
            return True
        return False

    def mark_stopped(self, tid: str, reason: str = "用户停止") -> bool:
        """把 running/queued 任务立即落盘为 stopped（幂等）。

        用于停止接口的 UI 兜底：停止信号已发，但协程可能卡在单次长 LLM/工具调用，
        或任务是服务重启后的孤儿（无协程消费信号）。已处于终态的任务不改写。
        返回是否发生状态变更。
        """
        t = self._tasks.get(tid)
        if not t:
            return False
        meta = t["meta"]
        if meta.get("status") in ("done", "error", "stopped", "blocked"):
            return False
        meta["status"] = "stopped"
        meta["stop_reason"] = reason
        self._save_meta(tid)
        return True

    def emit_stopped_once(self, tid: str, reason: str = "用户停止", extra: dict | None = None):
        """终态 task.stopped 只发一次（停止接口即时推送与 agent 收尾可能各发一次）。

        停止接口在模型请求仍在飞行时先调用本方法，让前端立即关闭事件流、恢复输入；
        后台 agent 协程稍后收尾时再次调用会被去重，避免终端打印两条“已停止”。
        """
        t = self._tasks.get(tid)
        if not t or t.get("stop_emitted"):
            return None
        t["stop_emitted"] = True
        data = {"reason": reason, "immediate": True}
        if extra:
            data.update(extra)
        return self.emit(tid, "task.stopped", data)

    def is_stopped(self, tid: str) -> bool:
        t = self._tasks.get(tid)
        return bool(t and t["stop"].is_set())


manager = TaskManager()
