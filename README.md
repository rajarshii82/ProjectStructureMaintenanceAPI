# Project Structure Maintenance API

FastAPI service that validates a Cognito JWT, ensures the user exists in
Postgres, and returns that user's projects with nested uploaded files.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Set the required runtime configuration:

```powershell
$env:POSTGRES_URL = "postgresql://USER:PASSWORD@HOST:5432/DB_NAME"
$env:COGNITO_REGION = "us-east-1"
$env:COGNITO_USER_POOL_ID = "your-user-pool-id"
$env:COGNITO_APP_CLIENT_ID = "your-app-client-id"
```

Run each API on its own port:

```powershell
uvicorn main:login_app --host 127.0.0.1 --port 8001 --reload
uvicorn main:project_app --host 127.0.0.1 --port 8002 --reload
uvicorn main:file_app --host 127.0.0.1 --port 8003 --reload
```

There is also a combined app for local testing:

```powershell
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

## AWS SAM

This project exposes a Lambda handler at `main.handler` using Mangum.

Build with a Lambda-compatible dependency environment:

```powershell
sam build --use-container
```

Run locally through API Gateway emulation:

```powershell
sam local start-api `
  --parameter-overrides `
  PostgresUrl="postgresql://USER:PASSWORD@HOST:5432/DB_NAME" `
  CognitoRegion="us-east-1" `
  CognitoUserPoolId="your-user-pool-id" `
  CognitoAppClientId="your-app-client-id"
```

Deploy:

```powershell
sam deploy --guided `
  --parameter-overrides `
  PostgresUrl="postgresql://USER:PASSWORD@HOST:5432/DB_NAME" `
  CognitoRegion="us-east-1" `
  CognitoUserPoolId="your-user-pool-id" `
  CognitoAppClientId="your-app-client-id"
```

## Database

The API reads its Postgres connection string from `POSTGRES_URL`.

## Endpoints

```http
POST http://127.0.0.1:8001/login
Authorization: Bearer <cognito-jwt>
```

Behavior:

- Validates the JWT signature, issuer, app client, expiration, and Cognito `sub`.
- Inserts into `users` only when `cognito_sub` does not already exist.
- Leaves existing users unchanged.
- Returns projects and their files from `projects` and `documents`.

Example response:

```json
{
  "status": "ok",
  "userId": "4b6d9f2f-4df5-4269-8a44-6c0c1dd5f8fb",
  "cognitoSub": "cognito-user-sub",
  "email": "user@example.com",
  "createdAt": "2026-07-07T21:55:00.123456+00:00",
  "projects": [
    {
      "id": "b873c904-2bbb-4905-9c44-3a454e9ab42b",
      "name": "Matter 1",
      "createdAt": "2026-07-07T22:00:00.123456+00:00",
      "files": [
        {
          "id": "54404d29-4bc8-4f7d-bc57-6a8826ffe3bf",
          "fileName": "nda.pdf",
          "fileType": "application/pdf",
          "s3Key": "cognito-user-sub/Matter 1/nda.pdf",
          "status": "UPLOADED",
          "createdAt": "2026-07-07T22:02:00.123456+00:00"
        }
      ]
    }
  ]
}
```

### Create project

```http
POST http://127.0.0.1:8002/projects
Authorization: Bearer <cognito-jwt>
Content-Type: application/json

{
  "name": "Matter 1"
}
```

Successful response:

```json
{
  "status": "ok",
  "project": {
    "id": "b873c904-2bbb-4905-9c44-3a454e9ab42b",
    "name": "Matter 1",
    "createdAt": "2026-07-07T22:00:00.123456+00:00",
    "files": []
  }
}
```

### Create file

```http
POST http://127.0.0.1:8003/files
Authorization: Bearer <cognito-jwt>
Content-Type: application/json

{
  "projectName": "Matter 1",
  "fileName": "nda.pdf",
  "fileType": "application/pdf",
  "s3Key": "cognito-user-sub/Matter 1/nda.pdf",
  "status": "UPLOADED"
}
```

The API finds the latest project with that `projectName` belonging to the
logged-in Cognito user, then inserts the file into `documents`.

Successful response:

```json
{
  "status": "ok",
  "file": {
    "id": "54404d29-4bc8-4f7d-bc57-6a8826ffe3bf",
    "fileName": "nda.pdf",
    "fileType": "application/pdf",
    "s3Key": "cognito-user-sub/Matter 1/nda.pdf",
    "status": "UPLOADED",
    "createdAt": "2026-07-07T22:02:00.123456+00:00"
  }
}
```
