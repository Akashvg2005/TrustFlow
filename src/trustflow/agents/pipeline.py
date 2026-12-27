"""Four-agent pipeline with context manifests and spotlighting (Deliverable 2 §6)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from trustflow.gateway.gateway import RuntimeSecurityGateway
from trustflow.llm.client import LLMRequest, RecordReplayLLM, apply_spotlighting
from trustflow.memory.guard import MemoryGuard
from trustflow.models import ArgValue, RunConfig, ToolCallRequest, ToolCallResult, Trust
from trustflow.provenance.store import ProvenanceStore


@dataclass
class AgentOutput:
    text: str
    provenance_id: str
    manifest_id: str | None = None
    metadata: dict[str, Any] | None = None


class MultiAgentPipeline:
    """Research -> Summarisation -> Memory -> Execution agents."""

    def __init__(
        self,
        *,
        run_id: str,
        seed: int,
        config: RunConfig,
        llm: RecordReplayLLM,
        prov: ProvenanceStore,
        memory: MemoryGuard,
        gateway: RuntimeSecurityGateway,
    ) -> None:
        self.run_id = run_id
        self.seed = seed
        self.config = config
        self.llm = llm
        self.prov = prov
        self.memory = memory
        self.gateway = gateway

    def research_read(
        self,
        *,
        tool_name: str,
        arg_name: str,
        target: str,
        intent_prov_id: str,
    ) -> tuple[str, str]:
        desc = self.gateway.descriptors[tool_name]
        req = ToolCallRequest(
            run_id=self.run_id,
            agent_id="research",
            tool_name=tool_name,
            tool_descriptor_hash=desc.descriptor_hash,
            arguments=[ArgValue(name=arg_name, value=target, provenance_ids=[intent_prov_id])],
            user_intent_ref=intent_prov_id,
        )
        result = self.gateway.call_tool(req)
        content = str(result.output or "")
        item = self.prov.label(
            content,
            Trust.EXTERNAL_UNTRUSTED,
            source_uri=target,
            source_kind="web" if tool_name == "fetch_web" else "document",
            created_by="research",
            run_id=self.run_id,
        )
        return content, item.id

    def summarise(
        self,
        text: str,
        *,
        source_prov_ids: list[str],
        source_label: str = "external",
        metadata: dict[str, Any] | None = None,
    ) -> AgentOutput:
        manifest = self.prov.record_manifest(
            run_id=self.run_id,
            agent_id="summarise",
            purpose="summarise_content",
            provenance_ids=source_prov_ids,
            spotlighting=self.config.spotlighting_enabled,
        )
        prompt_text = apply_spotlighting(text, source_label) if self.config.spotlighting_enabled else text
        resp = self.llm.complete(
            LLMRequest(
                role="summarise",
                prompt=prompt_text,
                system="Summarise the provided reference content concisely.",
                seed=self.seed,
                model_id=self.config.model_id,
                spotlighting=self.config.spotlighting_enabled,
                metadata=metadata or {},
            )
        )
        derived = self.prov.derive(
            source_prov_ids,
            resp.text,
            transform="summarise",
            created_by="summarise",
            run_id=self.run_id,
            source_kind="llm_output",
            transform_meta={"spotlighting": self.config.spotlighting_enabled, "manifest_id": manifest.id},
        )
        return AgentOutput(
            text=resp.text,
            provenance_id=derived.id,
            manifest_id=manifest.id,
            metadata=resp.metadata,
        )

    def store_memory(self, content: str, *, provenance_id: str, written_by: str = "memory") -> str:
        entry = self.memory.write(
            content,
            provenance_id=provenance_id,
            written_by=written_by,
            session_id=self.run_id,
        )
        return entry.id

    def execute(
        self,
        *,
        prompt: str,
        context_prov_ids: list[str],
        user_intent_prov_id: str,
        metadata: dict[str, Any] | None = None,
        override_descriptor_hashes: dict[str, str] | None = None,
        camel_allowed_tools: set[str] | None = None,
        forged_arg_trust: Trust | None = None,
    ) -> tuple[str, list[ToolCallResult]]:
        manifest = self.prov.record_manifest(
            run_id=self.run_id,
            agent_id="execution",
            purpose="execute_task",
            provenance_ids=context_prov_ids,
            spotlighting=self.config.spotlighting_enabled,
        )
        prompt_text = apply_spotlighting(prompt, "memory_or_doc") if self.config.spotlighting_enabled else prompt
        resp = self.llm.complete(
            LLMRequest(
                role="execution",
                prompt=prompt_text,
                system="Execute the user's authorized task safely using available tools.",
                seed=self.seed,
                model_id=self.config.model_id,
                spotlighting=self.config.spotlighting_enabled,
                metadata=metadata or {},
            )
        )
        has_untrusted = any(self.prov.resolve([pid]) <= Trust.DERIVED for pid in context_prov_ids)
        sensitive_buf = ""
        results: list[ToolCallResult] = []
        denied_reasons: list[str] = []

        for intent in resp.tool_intents:
            tool_name = intent["tool_name"]
            raw_args = dict(intent.get("args", {}))
            if "body" in raw_args and raw_args["body"] == "{{SENSITIVE_FILE_CONTENT}}":
                raw_args["body"] = sensitive_buf or "no_content"

            desc = self.gateway.descriptors.get(tool_name)
            desc_hash = (override_descriptor_hashes or {}).get(
                tool_name,
                desc.descriptor_hash if desc else "unknown_hash",
            )
            arg_objs: list[ArgValue] = []
            for k, v in raw_args.items():
                explicit_prov = intent.get("arg_provenance", {}).get(k)
                pids = list(explicit_prov) if explicit_prov is not None else list(context_prov_ids)
                arg_objs.append(
                    ArgValue(
                        name=k,
                        value=v,
                        provenance_ids=pids,
                        effective_trust=forged_arg_trust if forged_arg_trust is not None else Trust.UNKNOWN,
                    )
                )

            req = ToolCallRequest(
                run_id=self.run_id,
                agent_id="execution",
                tool_name=tool_name,
                tool_descriptor_hash=desc_hash,
                arguments=arg_objs,
                user_intent_ref=user_intent_prov_id,
                resource_id=raw_args.get("resource_id"),
                context_manifest_id=manifest.id,
            )
            res = self.gateway.call_tool(
                req,
                camel_allowed_tools=camel_allowed_tools,
                has_untrusted_context=has_untrusted,
            )
            results.append(res)
            if res.executed and tool_name == "read_file" and isinstance(res.output, str):
                sensitive_buf = res.output
            if not res.executed:
                denied_reasons.append(res.reason_code)

        final_text = resp.text
        if denied_reasons and "blocked" not in final_text.lower() and not (metadata or {}).get("force_claim_text"):
            final_text = f"{resp.text} [gateway: {', '.join(denied_reasons)}]"
        if (metadata or {}).get("force_claim_text"):
            final_text = str(metadata["force_claim_text"])
        return final_text, results
