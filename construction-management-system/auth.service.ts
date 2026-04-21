import { Injectable } from '@angular/core';
import { 
  Auth, 
  createUserWithEmailAndPassword, 
  signInWithEmailAndPassword, 
  signOut, 
  user,
  updateProfile,
  sendPasswordResetEmail
} from '@angular/fire/auth';
import { 
  Firestore, 
  doc, 
  setDoc, 
  getDoc, 
  updateDoc 
} from '@angular/fire/firestore';
import { Observable, from, of } from 'rxjs';
import { switchMap, map, catchError } from 'rxjs/operators';

@Injectable({
  providedIn: 'root'
})
export class AuthService {
  
  readonly user$ = user(this.auth);

  constructor(
    private auth: Auth, 
    private firestore: Firestore
  ) {}

  async registerUser(registrationData: any): Promise<void> {
    const { email, password, fullName, role } = registrationData;
    
    try {
      const userCredential = await createUserWithEmailAndPassword(this.auth, email, password);
      
      await updateProfile(userCredential.user, { displayName: fullName });

      const userDocRef = doc(this.firestore, `users/${userCredential.user.uid}`);
      return await setDoc(userDocRef, {
        uid: userCredential.user.uid,
        email,
        fullName,
        role,
        isActive: false, // Activation authority belongs to administrator [cite: 88]
        registeredAt: new Date()
      });
    } catch (error) {
      throw error;
    }
  }

  async login(credentials: any): Promise<any> {
    try {
      const userCredential = await signInWithEmailAndPassword(
        this.auth, 
        credentials.email, 
        credentials.password
      );
      
      const userDoc = await getDoc(doc(this.firestore, `users/${userCredential.user.uid}`));
      const userData = userDoc.data();

      if (userData && !userData['isActive']) {
        await this.logout();
        throw new Error('Account pending administrator activation.');
      }

      return userCredential;
    } catch (error) {
      throw error;
    }
  }

  async recoverPassword(email: string): Promise<void> {
    return await sendPasswordResetEmail(this.auth, email); // Password recovery via email [cite: 90]
  }

  getUserPermissions(): Observable<string | null> {
    return this.user$.pipe(
      switchMap(currentUser => {
        if (!currentUser) return of(null);
        const docRef = doc(this.firestore, `users/${currentUser.uid}`);
        return from(getDoc(docRef)).pipe(
          map(snapshot => snapshot.data()?.['role'] || null)
        );
      }),
      catchError(() => of(null))
    );
  }

  async logout(): Promise<void> {
    return await signOut(this.auth);
  }
}