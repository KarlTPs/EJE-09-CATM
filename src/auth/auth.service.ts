import { ConflictException, Injectable, NotFoundException, UnauthorizedException } from '@nestjs/common';
import { UpdateAuthDto } from './dto/update-auth.dto';
import { CreateUserDto } from './dto/create-user.dto';
import { InjectRepository } from '@nestjs/typeorm';
import { User } from './entities/user.entity';
import { Repository } from 'typeorm';
import * as bcrypt from 'bcrypt';
import { LoginUserDto } from './dto/login-user.dto';

@Injectable()
export class AuthService {
  constructor(@InjectRepository(User) private userRepo: Repository<User>){
    
  }
  
  async create(createUserDto: CreateUserDto) {
    // Desestructurar 
    const numRound = 10

    const {email, password} = createUserDto; 
    // Verificar que el email no existe 
    const emailExist = await this.userRepo.findOneBy({email})
    if(emailExist){
      const error = {
        "statusCode": 409,
        "error": "Conflict",
        "message": ["El email ya existe"] 
      }
      throw new ConflictException(error) 
    }
    // Encriptar la contraseña
    const hashPassword = await bcrypt.hash(password, numRound)
    createUserDto.password = hashPassword; 

    // Guardar en la base de datos 
    return this.userRepo.save(createUserDto);
  }

  async login(loginUserDto:LoginUserDto) {
    const {email, password} = loginUserDto; 
    
    // Verificar que el email existe 
    // Comparar contraseñas que sean iguales
    const emailExist = await this.userRepo.findOneBy({email})
    if(!emailExist){
      const error = {
        "statusCode": 404,
        "error": "Not Found",
        "message": ["El usuario no existe"] 
      }

      throw new NotFoundException(error)
    }
    // Comparar las contraseñas 
    const matchPassword = await bcrypt.compare(password, emailExist.password)
    if(!matchPassword) {
      const error = {
        "statusCode": 401,
        "error": "Unauthorized",
        "message": ["Contrasena incorrecta"]
      }

      throw new UnauthorizedException(error)
    }

    // Regresar token
  }

  findAll() {
    return `This action returns all auth`;
  }

  findOne(id: number) {
    return `This action returns a #${id} auth`;
  }

  update(id: number, updateAuthDto: UpdateAuthDto) {
    return `This action updates a #${id} auth`;
  }

  remove(id: number) {
    return `This action removes a #${id} auth`;
  }
}
