const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { usuarios: usuariosMock, alunos: alunosMock } = require('./data');

const app = express();
app.use(express.json());

const JWT_SECRET = 'sua_chave_secreta_aqui';

let usuarios = [...usuariosMock];
let alunos = [...alunosMock];

function autenticar(req, res, next) {
  const token = req.headers['authorization'];
  
  if (!token) {
    return res.status(401).json({ message: 'Acesso negado. Token não fornecido.' });
  }

  const tokenLimpo = token.replace('Bearer ', '');

  try {
    const decoded = jwt.verify(tokenLimpo, JWT_SECRET);
    req.usuario = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ message: 'Token inválido!' });
  }
}

app.post('/register', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: 'Username e password são obrigatórios!' });
  }

  const usuarioExiste = usuarios.find(u => u.username === username);
  if (usuarioExiste) {
    return res.status(400).json({ message: 'Usuário já cadastrado!' });
  }

  const senhaHash = await bcrypt.hash(password, 10);

  const novoUsuario = {
    id: usuarios.length + 1,
    username,
    password: senhaHash
  };

  usuarios.push(novoUsuario);
  
  res.status(201).json({ message: 'Usuário criado!' });
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: 'Username e password são obrigatórios!' });
  }

  const usuario = usuarios.find(u => u.username === username);
  if (!usuario) {
    return res.status(401).json({ message: 'Credenciais inválidas!' });
  }

  const senhaValida = await bcrypt.compare(password, usuario.password);
  if (!senhaValida) {
    return res.status(401).json({ message: 'Credenciais inválidas!' });
  }

  const token = jwt.sign(
    { id: usuario.id, username: usuario.username },
    JWT_SECRET,
    { expiresIn: '24h' }
  );

  res.json({ 
    message: `Login efetuado pelo usuário ${usuario.username}`,
    jwt: token 
  });
});

app.get('/alunos', autenticar, (req, res) => {
  res.json(alunos);
});

app.get('/alunos/medias', autenticar, (req, res) => {
  const medias = alunos.map(aluno => {
    const media = (aluno.nota1 + aluno.nota2) / 2;
    return {
      nome: aluno.nome,
      media: media.toFixed(2)
    };
  });

  res.json(medias);
});

app.get('/alunos/aprovados', autenticar, (req, res) => {
  const aprovados = alunos.map(aluno => {
    const media = (aluno.nota1 + aluno.nota2) / 2;
    return {
      nome: aluno.nome,
      status: media >= 6 ? 'aprovado' : 'reprovado'
    };
  });

  res.json(aprovados);
});

app.get('/alunos/:id', autenticar, (req, res) => {
  const id = parseInt(req.params.id);
  const aluno = alunos.find(a => a.id === id);

  if (!aluno) {
    return res.status(404).json({ message: 'Aluno não encontrado!' });
  }

  res.json(aluno);
});

app.post('/alunos', autenticar, (req, res) => {
  const { id, nome, ra, nota1, nota2 } = req.body;

  if (!id || !nome || !ra || nota1 === undefined || nota2 === undefined) {
    return res.status(400).json({ message: 'Todos os campos são obrigatórios! (id, nome, ra, nota1, nota2)' });
  }

  const alunoExiste = alunos.find(a => a.id === id);
  if (alunoExiste) {
    return res.status(400).json({ message: 'Aluno com este ID já cadastrado!' });
  }

  const raExiste = alunos.find(a => a.ra === ra);
  if (raExiste) {
    return res.status(400).json({ message: 'Aluno com este RA já cadastrado!' });
  }

  const novoAluno = { id, nome, ra, nota1, nota2 };
  alunos.push(novoAluno);

  res.status(201).json({ 
    message: 'Aluno criado com sucesso!',
    aluno: novoAluno
  });
});

app.put('/alunos/:id', autenticar, (req, res) => {
  const id = parseInt(req.params.id);
  const { nome, ra, nota1, nota2 } = req.body;

  const index = alunos.findIndex(a => a.id === id);
  if (index === -1) {
    return res.status(404).json({ message: 'Aluno não encontrado!' });
  }

  if (nome) alunos[index].nome = nome;
  if (ra) alunos[index].ra = ra;
  if (nota1 !== undefined) alunos[index].nota1 = nota1;
  if (nota2 !== undefined) alunos[index].nota2 = nota2;

  res.json({ 
    message: 'Aluno atualizado com sucesso!',
    aluno: alunos[index]
  });
});

app.delete('/alunos/:id', autenticar, (req, res) => {
  const id = parseInt(req.params.id);
  const index = alunos.findIndex(a => a.id === id);

  if (index === -1) {
    return res.status(404).json({ message: 'Aluno não encontrado!' });
  }

  alunos.splice(index, 1);
  res.json({ message: 'Aluno removido!' });
});

app.get('/', (req, res) => {
  res.json({ message: 'API de Alunos - Sistema funcionando!' });
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Servidor rodando na porta ${PORT}`);
});