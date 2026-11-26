# Central privada de câmeras autorizadas (até 10)

## O que este pacote faz
- Painel administrativo protegido por e-mail e senha.
- Links individuais de convite para transmissão; o administrador pode revogar convites.
- Até 10 transmissores simultâneos por processo.
- Vídeo WebRTC; o servidor de sinalização não grava nem armazena vídeo.
- Interface responsiva em português.

## Limitação importante sobre hospedagem grátis
Hospedagem gratuita NÃO garante operação 24/7. No Render, serviços gratuitos entram em suspensão após 15 minutos sem tráfego de entrada, podem reiniciar, têm 750 horas gratuitas por workspace/mês e não aceitam disco persistente. O armazenamento local pode ser apagado. Use apenas para demonstração/teste. Para disponibilidade contínua real, será necessário um plano pago ou um servidor próprio. O subdomínio gratuito do provedor normalmente fornece HTTPS, então domínio próprio não é obrigatório.

## Deploy de teste no Render
1. Crie um repositório Git e envie todos os arquivos desta pasta.
2. No Render, crie um Web Service a partir do repositório ou use o `render.yaml`.
3. O blueprint free não configura disco persistente, porque serviços gratuitos do Render não aceitam discos persistentes. O SQLite local e os convites podem ser perdidos ao reiniciar, suspender ou publicar novamente; use apenas para teste.
4. Defina as variáveis:
   - `ADMIN_EMAIL`: e-mail do administrador.
   - `ADMIN_PASSWORD_HASH`: hash bcrypt da senha administrativa.
   - `SESSION_SECRET`: segredo aleatório com pelo menos 32 caracteres (o Render pode gerar automaticamente).
   - `APP_ORIGIN`: URL pública do serviço, por exemplo `https://nome-do-app.onrender.com`.
   - `MAX_CAMERAS`: `10`.
   - `DB_PATH`: caminho de arquivo gravável e persistente se houver disco.
5. O comando de build é `npm install`; o de start é `npm start`.
6. Abra a URL HTTPS do serviço e faça login. Crie convites no painel e envie cada link apenas à pessoa correspondente.

## Gerar hash bcrypt para a senha
Localmente, nesta pasta:
```bash
npm install
node -e "const b=require('bcryptjs'); console.log(b.hashSync(process.argv[1],12))" "SUA_SENHA_FORTE"
```
Copie o resultado para `ADMIN_PASSWORD_HASH`. Não coloque a senha diretamente no código, repositório, HTML ou conversa. Use senha única e forte.

## Teste local
```bash
npm install
# Defina as variáveis de ambiente antes de iniciar:
# ADMIN_EMAIL=... ADMIN_PASSWORD_HASH=... SESSION_SECRET=... DB_PATH=./data.sqlite
npm start
```
Abra `http://localhost:8080`. Para câmera, navegadores permitem getUserMedia em localhost. Pela internet, use HTTPS.

## TURN e redes móveis
O projeto vem com STUN para facilitar a negociação. Algumas operadoras e redes NAT exigem TURN. Para uso confiável, configure coturn em um servidor acessível e use credenciais temporárias. Este pacote ainda não fornece credenciais TURN temporárias na interface do transmissor; o TURN deve ser integrado antes de produção. Sem TURN, certas conexões podem não funcionar.

## Notas técnicas e segurança antes de produção
- O exemplo usa sessões em memória: reiniciar o processo encerra sessões ativas e exige novo login.
- Convites são guardados em SQLite; use armazenamento persistente. Sem disco persistente, convites podem ser perdidos em reinícios.
- O painel e o signaling foram projetados para um único administrador visualizador por processo.
- A revogação por rótulo revoga convites com o mesmo nome; use rótulos únicos.
- Para implantação pública de produção, acrescente autenticação CSRF/origem, auditoria, gestão de usuários, credenciais TURN temporárias, limites por IP, monitoramento e backup. Não use para vigilância de terceiros sem consentimento claro.
- O aplicativo não captura secretamente, não grava e não oferece acesso remoto à câmera sem a ação e permissão do usuário.

## Sobre 24/7
O processo pode ficar online enquanto o provedor o mantiver ativo, mas não é possível prometer 24/7 em hospedagem gratuita. Para operação contínua, contrate VPS/instância sempre ativa, armazenamento persistente e TURN. Além disso, cada celular precisa permanecer ligado, carregando, conectado à internet e com a página ativa; Android/iOS podem suspender câmera e navegador em segundo plano.
