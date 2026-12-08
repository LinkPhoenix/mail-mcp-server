# Portainer

Use a standalone Docker environment. Create a Git-backed stack against a reviewed fork ref. Select `compose.yaml` and add `compose.traefik.yaml` as an additional Compose file. If your Portainer setup does not build Git stacks, build the image from the same commit on the target engine and use that local image in the stack. For registry deployments reference a reviewed, authorized tag or digest.

Set the variables from `.env.example` in the Stack environment. Set `MAIL_SECRETS_DIR` to an absolute path on the Docker endpoint host. Confirm that mounted files are readable by container UID 10001. Use the existing Traefik network name and a valid certificate resolver.

Review the resolved Compose config and verify that the container becomes healthy and returns an OAuth challenge. Swarm requires a separate deployment with Swarm secrets and a registry image. [Portainer stack documentation](https://docs.portainer.io/user/docker/stacks/add)
