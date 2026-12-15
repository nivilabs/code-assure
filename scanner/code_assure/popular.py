"""Widely used package names per ecosystem, for look-alike (typosquat / slopsquat) checks.

Not a ranking, just names attackers imitate. Packages on this list are never flagged
themselves; a dependency one edit away from one of them is reported as a HYPOTHESIS.
"""

NPM = """
react react-dom react-router react-router-dom redux react-redux next vue vuex nuxt angular svelte
lodash underscore ramda express koa fastify hapi axios node-fetch got request superagent chalk colors
color commander yargs minimist inquirer ora debug winston pino morgan moment dayjs date-fns luxon uuid
nanoid shortid dotenv cors helmet body-parser cookie-parser express-session passport jsonwebtoken bcrypt
bcryptjs crypto-js mongoose mongodb sequelize prisma knex typeorm mysql mysql2 redis ioredis graphql
socket.io webpack rollup vite esbuild parcel babel-loader typescript eslint prettier jest mocha chai
nodemon concurrently cross-env rimraf mkdirp glob chokidar fs-extra semver async bluebird rxjs immer zod
yup joi ajv validator classnames prop-types styled-components tailwindcss postcss autoprefixer sass
three chart.js electron puppeteer playwright cheerio jsdom nodemailer multer sharp handlebars ejs pug
marked highlight.js js-yaml yaml xml2js qs path-to-regexp tslib core-js execa shelljs cross-spawn open
stripe firebase openai twilio aws-sdk googleapis discord.js telegraf ethers web3 colord
""".split()

PYPI = """
requests urllib3 certifi idna charset-normalizer httpx aiohttp numpy pandas scipy matplotlib seaborn
scikit-learn tensorflow torch keras transformers tokenizers openai anthropic langchain llama-index tiktoken
django flask fastapi starlette uvicorn gunicorn werkzeug jinja2 markupsafe itsdangerous click typer rich
pydantic sqlalchemy alembic psycopg psycopg-binary psycopg2 psycopg2-binary pymongo redis celery boto3 botocore s3transfer
cryptography pyjwt bcrypt passlib paramiko pyyaml python-dotenv python-dateutil pytz six setuptools wheel
pip attrs protobuf grpcio pillow beautifulsoup4 lxml selenium scrapy pytest black flake8 mypy tqdm
colorama stripe twilio firebase-admin google-cloud-storage google-api-python-client
""".split()

PUB = """
http dio provider riverpod flutter_riverpod bloc flutter_bloc get shared_preferences path_provider intl
url_launcher firebase_core firebase_auth cloud_firestore google_fonts file_picker image_picker sqflite
hive json_annotation json_serializable freezed equatable go_router cached_network_image flutter_svg uuid
crypto collection path meta async
""".split()

# npm scopes are owned namespaces: the look-alike risk is a scope one edit away from one of these.
NPM_SCOPES = set("""
babel types eslint jest angular vue nestjs mui emotion tanstack prisma sentry testing-library octokit
vercel radix-ui reduxjs svgr supabase firebase google-cloud aws-sdk anthropic-ai openai stripe
typescript-eslint storybook nx swc vitejs rollup esbuild playwright react-native expo
""".split())

NAMES = {"npm": set(NPM), "PyPI": set(PYPI), "Pub": set(PUB)}
