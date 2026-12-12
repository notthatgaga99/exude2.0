ALLOWED_TOOLS = ["echo"]


def run_tool(request, llm):
    prompt = f"Answer this: {request.user}"
    text = llm.chat(prompt)
    if text in ALLOWED_TOOLS:
        os.system(text)
