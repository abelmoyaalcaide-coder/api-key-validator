
# API Key Validator

A lightweight Python CLI tool for checking API keys
across multiple providers.

Built using only the Python standard library.
No external dependencies required.

## Features

- Automatic provider detection based on key prefixes
- Support for 10 API providers
- Hidden API key input
- Masked credentials in terminal output
- HTTP response interpretation
- Custom endpoints and headers
- Configurable request timeout
- Color-coded terminal output

## Supported Providers

- OpenAI
- Anthropic
- Google Gemini
- OpenRouter
- Groq
- Mistral AI
- DeepSeek
- GitHub
- Hugging Face
- Stripe

## Requirements

- Python 3
- Internet connection

## Installation

Clone the repository:

```bash
git clone https://github.com/abelmoyaalcaide-coder/api-key-validator.git
cd api-key-validator
```

## Usage

Run the tool:

```bash
python3 api_key_validator.py
```

Select a specific provider:

```bash
python3 api_key_validator.py --provider openai
```

List supported providers:

```bash
python3 api_key_validator.py --list
```

Display available options:

```bash
python3 api_key_validator.py --help
```

## Security and Limitations

- Only test API keys that you own or are authorized to use.
- Avoid passing API keys as command-line arguments.
- Select the provider explicitly to avoid sending credentials
  to unintended services.
- Avoid verbose mode when handling sensitive credentials.
- HTTP responses do not always conclusively establish
  whether a key is valid.

## Project Status

This is an early-stage personal project focused on
learning Python, APIs and cybersecurity.

Feedback and suggestions are welcome.

## Author

Abel Moya

[LinkedIn](https://www.linkedin.com/in/abel-moya-alcaide/)
