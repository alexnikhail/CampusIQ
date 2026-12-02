# CampusIQ – Solid Full-Stack Fix

This build fixes the requested functionality in the existing CampusIQ portal.

## Demo login
- Faculty: `faculty` / `1234`
- Student: `student` / `1234`

## Fixed / added
- Student leave-request form with pending/approved/rejected status and cancellation of pending requests.
- Real CRUD for students, clubs, club memberships, marks, extracurricular records, events, meetings, documents and leave requests.
- Faculty-only student directory and faculty-only cross-student records.
- Student privacy is enforced server-side: a student can only access their own attendance, marks, clubs, profile and leave records. Club/event listings for students are filtered to their own memberships.
- Student dashboard contains only their own aggregate data.
- Events are required to have a specific club.
- Voice attendance was rebuilt with browser speech recognition, microphone error handling, transcript capture, multiple command patterns, roster matching and review-before-save.
- AI assistant works with a local fallback even without an external AI service; an optional OpenAI-compatible endpoint can be configured with `AI_API_URL`, `AI_API_KEY`, and `AI_MODEL`.
- AI document drafting also has a local fallback and an optional external AI path.
- API errors are consistently JSON, including rate-limit errors, so the frontend does not hit the old JSON parse/reload problem.
- Login submission uses `preventDefault()` and does not reload the page repeatedly.
- JWT role checks, bcrypt password hashing, parameterized SQLite queries, foreign keys, audit logging, Helmet and API rate limiting are retained.

## Run
Requires Node.js 18+.

```bash
npm install
npm start
```

Open `http://localhost:3000`.

The database is created automatically as `campusiq.db`. For a clean demo dataset, delete `campusiq.db` before restarting.

## Optional external AI
Set these environment variables before starting:

```text
AI_API_URL=https://your-compatible-chat-endpoint
AI_API_KEY=your-key
AI_MODEL=your-model
JWT_SECRET=replace-this-in-production
```

The site still works without these AI variables using its local CampusIQ assistant/drafting fallback.

## Important production note
No software is literally unbreakable. This build adds server-side authorization and defense-in-depth, but a real college deployment should still use HTTPS, a production secret manager, real institutional identity/SSO, secure cookie-based sessions or an equivalent hardened session strategy, backups, monitoring and a reviewed security configuration.


## Gemini setup

This build prefers Gemini when `GEMINI_API_KEY` is present. Get a Gemini API key from Google AI Studio, then put it in `.env` (not `.env.example`). The server uses Gemini's OpenAI-compatible Chat Completions endpoint, so no extra npm package is required.

Example `.env`:
```env
GEMINI_API_KEY=your_real_key_here
GEMINI_MODEL=gemini-3.8-flash
```

OpenAI remains supported as an optional fallback if `GEMINI_API_KEY` is not set.
