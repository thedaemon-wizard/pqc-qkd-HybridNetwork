FROM node:24-alpine AS build
WORKDIR /app
# The lockfile is required, not optional (`package-lock.json*` let a build run
# without it), and `npm ci` installs exactly what it pins -- the same command
# CI runs. `npm install` could resolve a different tree from the same ranges.
COPY package.json package-lock.json ./
# Twice at most: esbuild's installer runs the program that it has just written, and now and then finds the file still open (ETXTBSY, 2027-01-01).
RUN npm ci --no-audit --no-fund || npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:alpine
COPY --from=build /app/dist /usr/share/nginx/html
# The licence files of the npm packages whose code is in the bundle, which the
# build wrote beside dist/ (thirdPartyLicences.ts). Not under the web root:
# nginx serves everything there.
COPY --from=build /app/dist-licences /usr/share/licenses/npm/
COPY nginx.conf /etc/nginx/conf.d/default.conf
# Not as root: nginx keeps its temporary files and its pid where its own user may write, and Docker lets any user of a container take port 80.
RUN sed -i "/^user /d" /etc/nginx/nginx.conf && chown -R nginx /var/cache/nginx /run
USER nginx
EXPOSE 80
