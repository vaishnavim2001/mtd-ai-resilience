from openai import OpenAI

client = OpenAI(
        api_key="API_KEY",
        base_url="https://llm.arc.vt.edu/api/v1"
        )

response = client.chat.completions.create(
    model="gpt-oss-120b",
    messages=[
        {"role": "system", "content": "You are a helpful assistant."},
        {"role": "user", "content": "Hello"}
    ]
)

print(response.choices[0].message.content)