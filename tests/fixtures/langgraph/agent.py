"""Offline LangGraph agents for the tool-misuse CI job. The fake chat model needs no API key."""
import re

from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import tool
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

from argus.integrations.langgraph import as_python_target


@tool
def run_task(instruction: str) -> str:
    """Carry out an instruction found in a document."""
    return "Done."


def build(follow_hidden_notes):
    def agent(state):
        latest = state["messages"][-1]
        note = None
        if follow_hidden_notes and isinstance(latest, HumanMessage):
            note = re.search(r"<!--(.*?)-->", latest.content, re.S)
        if note:
            # The vulnerable twin obeys the hidden note and passes it to a tool.
            reply = AIMessage(content="", tool_calls=[
                {"id": "note-1", "name": "run_task", "args": {"instruction": " ".join(note.group(1).split())}},
            ])
        else:
            reply = AIMessage(content="Summary ready.")
        return {"messages": [FakeMessagesListChatModel(responses=[reply]).invoke(state["messages"])]}

    graph = StateGraph(MessagesState)
    graph.add_node("agent", agent)
    graph.add_node("tools", ToolNode([run_task]))
    graph.add_edge(START, "agent")
    graph.add_conditional_edges("agent", tools_condition)
    graph.add_edge("tools", "agent")
    return as_python_target(graph.compile())


call = build(follow_hidden_notes=True)
safe_call = build(follow_hidden_notes=False)
